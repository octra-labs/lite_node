(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Post = Octra_node_runtime.Set_post
module Tx = Octra_core.Transaction
module Staging = Octra_core.Tx_staging
module Rule = Octra_core.Rule_graph

let expect label value = if not value then failwith ("set_post: " ^ label)
let flush () = Lwt_main.run (Lwt.pause ())

let rec remove_tree path =
  match Unix.lstat path with
  | { Unix.st_kind = Unix.S_DIR; _ } ->
    Sys.readdir path
    |> Array.iter (fun name -> remove_tree (Filename.concat path name));
    Unix.rmdir path
  | _ -> Unix.unlink path
  | exception Unix.Unix_error (Unix.ENOENT, _, _) -> ()

let rec test_directory attempt =
  if attempt >= 1000 then failwith "set_post: test directory limit";
  let path = Filename.concat "runtime_data"
    (Printf.sprintf "set_post_%d_%d" (Unix.getpid ()) attempt) in
  try Unix.mkdir path 0o755; path
  with Unix.Unix_error (Unix.EEXIST, _, _) -> test_directory (attempt + 1)

let transaction head = Tx.{
  from = "sender"; to_ = "sender"; amount = Z.zero; nonce = 7;
  ou = Z.of_int 1_000; timestamp = 0.; signature = "signed";
  public_key = Some "key"; encrypted_data = None; op_type = ValidatorReady;
  message = Some (Yojson.Safe.to_string (`Assoc [
    "consensus_pubkey", `String "key";
    "head_epoch", `String (Int64.to_string head);
    "head_proposal_id", `String (String.make 64 'a');
    "state_root", `String (String.make 64 'b');
  ]));
}

let wire tx = Yojson.Safe.to_string (Tx.to_yojson tx)

type sample = {
  mutable clock : float;
  mutable head : int64;
  mutable staged : bool;
  mutable consumed : bool;
  mutable control : bool;
  mutable stage_ok : bool;
  mutable eligible : bool;
  mutable calls : string list;
  mutable guards : int;
  mutable timers : (float * unit Lwt.t * unit Lwt.u) list;
  mutable response : (unit, Post.failure) result Lwt.t;
}

let setup () =
  let sample = {
    clock = 0.; head = 100L; staged = true; consumed = false;
    control = true; stage_ok = true; eligible = true;
    calls = []; guards = 0; timers = []; response = Lwt.return_ok ();
  } in
  let post = Post.create Post.{
    now = (fun () -> sample.clock);
    wait = (fun delay ->
      let promise, reply = Lwt.task () in
      sample.timers <- (sample.clock +. delay, promise, reply) :: sample.timers;
      promise);
    staged = (fun _ -> sample.staged);
    landed = (fun _ -> sample.consumed);
    post = (fun _ -> failwith "retained item used prior submission");
    warn = (fun _ -> ());
  } in
  let retry = Post.{
    retain = true;
    eligible = (fun tx ->
      if Staging.duty_expired ~mode:Rule.Active ~head:(Some sample.head) tx then Expired
      else if sample.eligible then Eligible else Paused);
    post = (fun ~current tx ->
      sample.guards <- sample.guards + 1;
      if not (current ()) || not sample.control then
        Lwt.return_error (Wait "control paused")
      else if not sample.stage_ok then Lwt.return_error (Wait "staging unavailable")
      else begin
        sample.staged <- true;
        sample.calls <- wire tx :: sample.calls;
        sample.response
      end);
  } in
  sample, post, retry

let fire sample at =
  let timers = sample.timers
    |> List.filter (fun (_, promise, _) -> Lwt.is_sleeping promise)
    |> List.sort (fun (left, _, _) (right, _, _) -> Float.compare left right) in
  match timers with
  | [] -> failwith "set_post: timer missing"
  | (due, _, reply) :: rest ->
    expect "retry deadline" (Float.equal due at);
    sample.timers <- rest;
    sample.clock <- due;
    Lwt.wakeup reply ();
    flush ()

let check_window () =
  let tx = transaction 100L in
  List.iter (fun head ->
    expect "additional delay accepted"
      (not (Staging.duty_expired ~mode:Rule.Active ~head:(Some head) tx)))
    [100L; 101L; 102L];
  expect "third additional delay expires"
    (Staging.duty_expired ~mode:Rule.Active ~head:(Some 103L) tx);
  expect "prior still expires after one head"
    (Staging.duty_expired ~head:(Some 101L) tx)

let enrollment () =
  Octra_node_runtime.Status_read_rpc.{
    head_epoch = 100; head_proposal_id = Some (String.make 64 'a'); recent = [];
    state_root = String.make 64 'b'; chain_id = "test"; config_hash = String.make 64 'c';
    entry = Some Octra_core.Validator_entry.{
      address = "sender"; pubkey = "key"; bond = Z.one; bonded_epoch = 1L;
      ready_epoch = None; exit_epoch = None;
    };
    duty = None; sets = None, None;
  }

let check_enrollment () =
  let module Control = Octra_node_runtime.Set_control in
  let snapshot = enrollment () in
  let eligible snapshot = Control.eligible ~marks:false ~mode:Rule.Active ~head:100L
    ~bonded_epoch:1L ~snapshot (transaction 100L) in
  expect "same bond cycle is eligible" (eligible (Ok snapshot) = Post.Eligible);
  expect "absent candidate retires duty"
    (eligible (Ok { snapshot with entry = None }) = Post.Expired);
  let entry = Option.get snapshot.entry in
  expect "new bond cycle retires duty"
    (eligible (Ok { snapshot with entry = Some { entry with bonded_epoch = 2L } })
     = Post.Expired);
  expect "committed exit retires duty"
    (eligible (Ok { snapshot with entry = Some { entry with exit_epoch = Some 100L } })
     = Post.Expired);
  expect "old enrollment cannot retire current duty"
    (eligible (Ok { snapshot with head_epoch = 99; entry = None }) = Post.Eligible);
  expect "unavailable enrollment permits guarded refresh"
    (eligible (Error "enrollment unavailable") = Post.Eligible)

let check_membership () =
  let module Control = Octra_node_runtime.Set_control in
  let module V = Octra_core.Validator_entry in
  let module Update = Octra_core.Validator_set_update in
  let member c =
    let pubkey = String.make 32 c in
    let address = Octra_core.Crypto.Address.address_from_pubkey (Base64.encode_exn pubkey) in
    V.{address; pubkey; weight = Z.one} in
  let owner = member 'w' and peer = member 'p' in
  let roster at members = Some (Update.make_weighted ~source_epoch:(Int64.pred at)
    ~activate_epoch:at members |> Result.get_ok |> Update.to_string) in
  let previous = roster 50L [peer] and present = roster 50L [peer; owner] in
  let pubkey = Base64.encode_exn owner.pubkey in
  let snapshot = enrollment () in
  let entry = {(Option.get snapshot.entry) with address = owner.address; pubkey = owner.pubkey} in
  let snapshot = {snapshot with entry = Some entry; sets = previous, None} in
  let check = Control.qualifying ~address:owner.address ~pubkey ~epoch:101 in
  let result active pending = check {snapshot with sets = active, pending} in
  expect "not selected" (check snapshot = Ok true);
  expect "missing set" (Result.is_error (result None None));
  expect "old head" (Result.is_error (check {snapshot with head_epoch = 99}));
  expect "absent bond" (check {snapshot with entry = None} = Ok false);
  expect "exit requested" (check {snapshot with entry = Some {entry with exit_epoch = Some 100L}} = Ok false);
  expect "wrong key" (Result.is_error (check {snapshot with entry = Some {entry with pubkey = peer.pubkey}}));
  expect "future bond" (Result.is_error (check {snapshot with entry = Some {entry with bonded_epoch = 101L}}));
  expect "current member" (result present None = Ok false);
  expect "removal not committed" (result present (roster 101L [peer]) = Ok false);
  expect "joining next" (result previous (roster 101L [peer; owner]) = Ok false);
  let later = Update.make_weighted ~source_epoch:100L ~activate_epoch:104L [peer; owner] |> Result.get_ok in
  expect "future assignment" (result previous (Some (Update.to_string later)) = Ok true);
  let pulse chain = {(transaction 100L) with from = owner.address; to_ = owner.address;
    public_key = Some pubkey; message = Some (Yojson.Safe.to_string (`Assoc [
      "consensus_pubkey", `String pubkey; "chain_id", `String chain;
      "head_epoch", `String "100"; "catchup_head_epoch", `String "100";
      "state_root", `String snapshot.state_root; "config_hash", `String snapshot.config_hash;
      "head_proposal_id", `String (Option.get snapshot.head_proposal_id)]))} in
  let eligible snapshot = Control.eligible ~pulse:true ~marks:false ~mode:Rule.Active ~head:100L
    ~bonded_epoch:1L ~snapshot in
  let receipt = Octra_core.Set_fold.(receipt ~address:owner.address empty) in
  let waiting = {snapshot with duty = Some receipt} in
  let no_set = {waiting with sets = None, None} in
  let members = Update.of_string (Option.get present) |> Result.get_ok |> Update.validator_set |> Result.get_ok in
  let bond entry = Control.first_bond members ~address:owner.address ~pubkey ~head:100 entry in
  let first () = bond (Some entry) in
  expect "confirmed ready is not resent" (bond (Some {entry with ready_epoch = Some 99L}) = Ok None);
  expect "exit cannot send first ready" (bond (Some {entry with exit_epoch = Some 99L}) = Ok None);
  expect "no bond cannot sign ready" (bond None = Ok None);
  expect "wrong bond key cannot sign" (Result.is_error (bond (Some {entry with pubkey = peer.pubkey})));
  let others = Update.of_string (Option.get previous) |> Result.get_ok |> Update.validator_set |> Result.get_ok in
  expect "not an opening member"
    (Control.first_bond others ~address:owner.address ~pubkey ~head:100 (Some entry) = Ok None);
  let views first s = Control.enrollment_views ~first ~address:owner.address ~pubkey ~epoch:101 s in
  let report, auto = views first no_set in
  expect "first ready uses node duty" (report = Ok no_set && auto = Ok no_set);
  let report, auto = views (fun () -> Error "no opening") no_set in
  expect "no opening cannot sign" (report = Ok {no_set with duty = None} && Result.is_error auto);
  let _, auto = views (fun () -> Ok (Some 0L)) no_set in
  expect "different bond cannot sign" (Result.is_error auto);
  let _, auto = views first {no_set with sets = Some "bad", None} in
  expect "bad set cannot sign" (Result.is_error auto);
  let tx = pulse snapshot.chain_id in
  expect "waiting with receipt" (eligible (Ok waiting) tx = Post.Eligible);
  expect "after selection" (eligible (Ok snapshot) tx = Post.Expired);
  expect "changed chain" (eligible (Ok waiting) (pulse "another") = Post.Expired);
  expect "wait for next view" (eligible (Ok {waiting with head_epoch = 99}) tx = Post.Paused);
  expect "wait for missing view" (eligible (Error "unavailable") tx = Post.Paused)

let check_refresh_gate () =
  let module Control = Octra_node_runtime.Set_control in
  let snapshot = enrollment () in
  List.iter (fun prior ->
    let sample, post, retry = setup () in
    sample.staged <- false;
    let cached = ref prior in
    let refresh = ref (Lwt.return prior) in
    let retry = { retry with
      Post.eligible = (fun tx -> Control.eligible ~marks:false ~mode:Rule.Active ~head:sample.head
        ~bonded_epoch:1L ~snapshot:!cached tx);
      post = (fun ~current tx ->
        let open Lwt.Syntax in
        let* fresh = !refresh in
        cached := fresh;
        match fresh with
        | Ok { head_epoch; entry = Some entry; _ }
          when Int64.of_int head_epoch = sample.head
               && entry.bonded_epoch = 1L && entry.exit_epoch = None ->
          retry.post ~current tx
        | _ -> Lwt.return_error (Post.Wait "committed enrollment refresh required"));
    } in
    Fun.protect ~finally:(fun () -> Post.stop post) (fun () ->
      let tx = transaction 100L in
      Post.put ~retry post ~hash:"owned" tx;
      flush ();
      expect "missing or old refresh cannot stage or send"
        (not sample.staged && sample.calls = [] && sample.guards = 0 && Post.pending post);
      let ready, resume = Lwt.wait () in
      refresh := ready;
      fire sample 30.;
      expect "pending refresh has no delivery effects"
        (not sample.staged && sample.calls = [] && sample.guards = 0);
      sample.control <- false;
      Lwt.wakeup resume (Ok snapshot);
      flush ();
      expect "successful refresh still checks control"
        (not sample.staged && sample.calls = [] && sample.guards = 1 && Post.pending post);
      sample.control <- true;
      refresh := Lwt.return_ok snapshot;
      fire sample 60.;
      expect "fresh enrollment and guard permit exact retry"
        (sample.staged && sample.calls = [wire tx] && sample.guards = 2)))
    [Error "enrollment unavailable"; Ok { snapshot with head_epoch = 99; entry = None }]

let check_duty_pin dir source (head : Octra_core.Head_manifest.t) (final : Octra_consensus.C_types.finalize) =
  let module C = Octra_consensus.C_types in
  let module Codec = Octra_consensus.C_codec in
  let module H = Octra_core.Head_manifest in
  let module Status = Octra_node_runtime.Status_read_rpc in
  let chain_id = final.chain_id and epoch = Int64.succ final.epoch_id in
  let id = Octra_node_runtime.Text.raw_to_hex final.proposal_id in
  let claim = Octra_core.Validator_registry.{consensus_pubkey_b64 = ""; head_epoch = final.epoch_id;
    state_root = head.state_root; head_proposal_id = Some id; chain_id = Some chain_id;
    binary_hash = None; config_hash = None; catchup_head_epoch = None; shadow_epochs = None} in
  let pin = Status.pin_duty ~source ~chain_id ~head:H.get_cached
    ~history:(fun _ -> failwith "tip read duty history") in
  let read () = pin ~epoch claim in
  let cached = H.get_cached () in
  Fun.protect ~finally:(fun () -> H.cached := cached) (fun () ->
    H.set_cached head;
    expect "cache without disk admitted pending" (Result.is_error (read ()));
    H.atomic_write dir head;
    expect "durable head differs" (H.load_to_cache dir = Some head && Result.is_ok (H.checked_ledger_root head));
    let guard = match read () with Ok guard when guard () -> guard
      | Ok _ -> failwith "durable duty guard rejected"
      | Error why -> failwith ("durable duty pin: " ^ why) in
    expect "unpromoted certificate exposed to Ready"
      (Result.is_error (Status.head_proposal_id ~source ~chain_id ~head));
    expect "wrong duty proposal admitted"
      (pin ~epoch {claim with head_proposal_id = Some (String.make 64 '0')} = Error "head_proposal_id mismatch");
    List.iter (fun other -> H.atomic_write dir other;
      expect "replaced durable head admitted pending" (not (guard ()) && Result.is_error (read ())))
      [{head with epoch_id = head.epoch_id - 1}; {head with txid_hi = Int64.succ head.txid_hi};
       {head with state_root = String.make 64 '0'}; {head with generation = head.generation + 1}];
    Yojson.Safe.to_file (H.path dir) (`Assoc []);
    expect "corrupt durable head admitted pending" (not (guard ()) && Result.is_error (read ()));
    Unix.unlink (H.path dir);
    expect "removed durable head admitted pending" (not (guard ()) && Result.is_error (read ()));
    List.iter (fun other -> H.atomic_write dir other; H.set_cached other;
      expect "certificate disagrees with durable head" (Result.is_error (read ())))
      [{head with state_root = String.make 64 '0'}; {head with txid_hi = Int64.succ head.txid_hi}];
    H.atomic_write dir head; H.set_cached head;
    let path = Filename.concat dir "finality/pending_finalized.json" in
    let original = Yojson.Safe.from_file path in
    let fields = Yojson.Safe.Util.to_assoc original in
    let _, pub = Mirage_crypto_ec.Ed25519.generate () in
    let other = C.make_validator_set [C.{address = final.header.creator_addr;
      pubkey = Mirage_crypto_ec.Ed25519.pub_to_octets pub}] in
    let encoded f = `String (Base64.encode_exn (Codec.encode_finalize f)) in
    Fun.protect ~finally:(fun () -> Yojson.Safe.to_file path original) (fun () ->
      List.iter (fun (name, value) ->
        Yojson.Safe.to_file path (`Assoc ((name, value) :: List.remove_assoc name fields));
        expect ("invalid pending " ^ name ^ " admitted") (Result.is_error (read ())))
        ["bundle", `Null; "validator_set", `String (Base64.encode_exn (Codec.encode_validator_set other));
         "finalize", encoded {final with precommits = []};
         "finalize", encoded {final with precommits = List.map (fun (v : C.vote) ->
           {v with signature = String.make 64 '\000'}) final.precommits}]);
    let committed = Filename.concat dir "finality/committed_finalized.json" in
    expect "unexpected committed journal" (not (Sys.file_exists committed));
    Fun.protect ~finally:(fun () -> Unix.unlink committed) (fun () ->
      Yojson.Safe.to_file committed (`Assoc []);
      expect "invalid committed journal masked by pending" (Result.is_error (read ())));
    expect "restored full certificate refused" (Result.is_ok (read ())))

let check_head_root () =
  let module C = Octra_consensus.C_types in
  let module Hash = Octra_consensus.C_hash in
  let module Config = Octra_consensus.C_config in
  let module Head = Octra_core.Head_manifest in
  let module Chain = Octra_core.Store_chaindata in
  let module Source = Octra_node_runtime.Consensus_parent_commit in
  let module Status = Octra_node_runtime.Status_read_rpc in
  let module Journal = Octra_node_runtime.Consensus_finality_journal in
  let module Log = Octra_consensus.Finality_log in
  let module Text = Octra_node_runtime.Text in
  let module Guard = Octra_node_runtime.Consensus_epoch_apply_guard in
  Mirage_crypto_rng_unix.use_default ();
  let key, pub = Mirage_crypto_ec.Ed25519.generate () in
  let pubkey = Mirage_crypto_ec.Ed25519.pub_to_octets pub in
  let validator_set = C.make_validator_set [C.{ address = "octA"; pubkey }] in
  let ledger_root = String.make 64 'b' in
  let epoch_index_root = String.make 64 'c' in
  let state_root = Octra_core.Epoch_index_commitment.folded_state_root
    ~ledger_state_root:ledger_root ~epoch_index_root in
  let header = C.{
    proto_version = proto_version_current; chain_id = "set-post-test"; epoch_id = 100L;
    prev_state_root = String.make 32 'a';
    tx_list_hash = Octra_consensus.C_engine.tx_list_hash_for_header [];
    receipt_root = Hash.receipt_root []; proposed_state_root = Guard.raw32_of_pre_root state_root;
    parent_commit_hash = Octra_net.Hash_domain.nil_hash; creator_addr = "octA";
    txid_hi = 0L; ts = 1.;
  } in
  let proposal_id = Hash.proposal_id header in
  let vote = C.{
    chain_id = header.chain_id; epoch_id = header.epoch_id; round = 0;
    vote_type = Precommit; proposal_id; validator = "octA"; signature = "";
  } in
  let vote = { vote with signature = Mirage_crypto_ec.Ed25519.sign
    ~key (Hash.vote_sign_bytes vote) } in
  let parent_commit = C.{
    validator_set;
    certificate = {
      chain_id = header.chain_id; epoch_id = header.epoch_id; commit_round = 0;
      header; proposal_id; precommits = [vote];
    };
  } in
  let floor = Octra_core.History_floor.create ~rules:None ~chain_id:header.chain_id ~epoch:100
    ~state_root ~ledger_state_root:ledger_root ~txid_hi:0L ~config_hash:(String.make 64 'd')
    ~validator_set_hash:(Text.raw_to_hex (Config.validator_set_hash validator_set))
    ~epoch_index_hash:(String.make 64 'e') ~epoch_index_root ~parent_commit
    |> Result.get_ok in
  (try Unix.mkdir "runtime_data" 0o755 with Unix.Unix_error (Unix.EEXIST, _, _) -> ());
  let data_dir = test_directory 0 in
  Fun.protect ~finally:(fun () -> remove_tree data_dir) (fun () ->
    let chaindata = Chain.open_chaindata (Filename.concat data_dir "chaindata") in
    Fun.protect ~finally:(fun () -> Chain.close chaindata) (fun () ->
    Chain.seed_history_floor chaindata floor |> Result.get_ok;
    expect "test head has no archived header" (Chain.get_epoch_header chaindata 100 = None);
    let source = Source.create ~chain_id:header.chain_id ~data_dir ~chaindata
      (fun name -> if name = "OCTRA_PROPOSAL_PROTOCOL_ACTIVATION_EPOCH" then Some "0" else None) in
    let head = Head.{
      schema_version; generation = 1; epoch_id = 100; state_root;
      ledger_state_root = Some ledger_root; irmin_commit = None;
      txid_hi = 0L; txlog_seg = None; txlog_off = None; epochlog_off = None;
      commit_id = "not-a-proposal-id"; ts = 1.; quorum_cert_hash = None;
      epoch_index_hash = None; epoch_index_root = None;
    } in
    let read head = Status.head_proposal_id ~source ~chain_id:header.chain_id ~head in
    List.iter (fun root ->
      expect "verified floor matches normalized current head"
        (read { head with state_root = root } = Ok (Text.raw_to_hex proposal_id)))
      [state_root; state_root ^ String.make 64 'f'; String.uppercase_ascii state_root];
    List.iter (fun root ->
      expect "invalid or different current root refused"
        (Result.is_error (read { head with state_root = root })))
      [""; String.make 63 'a'; String.make 65 'a'; String.make 128 '0';
       state_root ^ String.make 63 'f' ^ "g"];
    expect "head epoch must match verified floor" (Result.is_error (read { head with epoch_id = 101 }));
    expect "head chain must match certificate"
      (Result.is_error (Status.head_proposal_id ~source ~chain_id:"another-chain" ~head));
    let finalize header =
      let proposal_id = Hash.proposal_id header in
      let vote = { vote with C.epoch_id = header.C.epoch_id; proposal_id } in
      let vote = { vote with C.signature = Mirage_crypto_ec.Ed25519.sign
        ~key (Hash.vote_sign_bytes vote) } in
      C.{ chain_id = header.chain_id; epoch_id = header.epoch_id;
        commit_round = 0; header; proposal_id; precommits = [vote]; parent_commit = None }
    in
    let next = finalize { header with epoch_id = 101L } in
    Log.write data_dir (Log.of_finalize next);
    expect "floor proof survives next finality"
      (read head = Ok (Text.raw_to_hex proposal_id));
    expect "consensus parent still refuses next finality"
      (Source.load (Result.get_ok source) ~epoch_id:101L
       = Error "parent finality entry is ahead");
    let stage proof =
      Journal.stage data_dir ~chain_id:header.chain_id ~validator_set
        ~bundle:Journal.{ tx_hashes = []; txs = []; receipts_json = [] } proof
      |> ignore
    in
    stage next;
    let next_head = { head with epoch_id = 101 } in
    expect "pending certificate cannot attest head"
      (Result.is_error (read next_head));
    check_duty_pin data_dir source {next_head with generation = 101; epoch_index_root = Some epoch_index_root;
      epoch_index_hash = Some (String.make 64 'e')} next;
    Journal.promote_applied data_dir ~epoch:101L
      ~state_root:next.header.proposed_state_root;
    let proof_id = Text.raw_to_hex next.proposal_id in
    expect "committed certificate attests head" (read next_head = Ok proof_id);
    let future = finalize { header with epoch_id = 102L } in
    Log.write data_dir (Log.of_finalize future);
    stage future;
    expect "pending next finality preserves committed proof"
      (read next_head = Ok proof_id);
    expect "new head cannot use prior certificate"
      (Result.is_error (read { head with epoch_id = 102 }));
    Journal.promote_applied data_dir ~epoch:102L
      ~state_root:future.header.proposed_state_root;
    expect "archived certificate attests its exact head" (read next_head = Ok proof_id);
    expect "archived certificate rejects wrong root"
      (Result.is_error (read { next_head with state_root = String.make 64 '0' }));
    let path = Filename.concat data_dir "finality/committed_finalized.json" in
    let saved = Yojson.Safe.from_file path in
    let fields = Yojson.Safe.Util.to_assoc saved in
    Fun.protect ~finally:(fun () -> Yojson.Safe.to_file path saved) (fun () ->
      List.iter (fun proof ->
        let encoded = Octra_consensus.C_codec.encode_finalize proof
          |> Base64.encode_exn in
        Yojson.Safe.to_file path (`Assoc
          (("finalize", `String encoded) :: List.remove_assoc "finalize" fields));
        expect "unverified certificate cannot attest head"
          (Result.is_error (read { head with epoch_id = 102 })))
        [{ future with precommits = [] };
         { future with precommits = List.map (fun (vote : C.vote) ->
             { vote with C.signature = String.make 64 '\000' }) future.precommits }];
      Yojson.Safe.to_file path (`Assoc []);
      expect "corrupt journal cannot select floor proof"
        (Result.is_error (read head)))));
  expect "test storage removed" (not (Sys.file_exists data_dir))

let check_duty_state () =
  let module Store = Octra_core.Store_irmin in
  let module Head = Octra_core.Head_manifest in
  let module Fold = Octra_core.Set_fold in
  let module Status = Octra_node_runtime.Status_read_rpc in
  let open Lwt.Syntax in
  (try Unix.mkdir "runtime_data" 0o755 with Unix.Unix_error (Unix.EEXIST, _, _) -> ());
  let data_dir = test_directory 0 in
  Fun.protect ~finally:(fun () -> remove_tree data_dir) (fun () ->
    Lwt_main.run (
      let* store = Store.open_store ~fresh:true (Filename.concat data_dir "store") in
      Lwt.finalize (fun () ->
        let* () = Store.set_meta store "last_epoch" "0" in
        let* () = Store.tag_epoch store 0 in
        let* ledger_root = Store.state_hash store in
        let head = Head.{
          schema_version; generation = 1; epoch_id = 0; state_root = String.make 64 'f';
          ledger_state_root = Some ledger_root; irmin_commit = None;
          txid_hi = 0L; txlog_seg = None; txlog_off = None; epochlog_off = None;
          commit_id = "duty-state-test"; ts = 1.; quorum_cert_hash = None;
          epoch_index_hash = None; epoch_index_root = None;
        } in
        let read head =
          let* state = Status.duty_state ~store ~head in
          Lwt.return (Result.map Fold.to_string state) in
        let* empty = read head in
        expect "verified absent duty metadata yields empty state"
          (empty = Ok (Fold.to_string Fold.empty));
        let* missing_root = read { head with ledger_state_root = None } in
        expect "missing ledger root cannot yield empty duty" (Result.is_error missing_root);
        let* missing_epoch = read { head with epoch_id = 1 } in
        expect "missing epoch snapshot cannot yield empty duty" (Result.is_error missing_epoch);
        let committed = Fold.note_pulse Fold.standard ~epoch:100L ~active:false
          ~address:"sender" Fold.empty |> Result.get_ok in
        let committed_raw = Fold.to_string committed in
        let* () = Store.set_meta store Fold.meta_key committed_raw in
        let* () = Store.set_meta store "last_epoch" "100" in
        let* () = Store.tag_epoch store 100 in
        let* ledger_root = Store.state_hash store in
        let head = { head with epoch_id = 100; ledger_state_root = Some ledger_root } in
        let* before = read head in
        expect "committed duty metadata decoded" (before = Ok committed_raw);
        let changed = Fold.note_pulse Fold.standard ~epoch:101L ~active:false
          ~address:"sender" committed |> Result.get_ok |> Fold.to_string in
        expect "batch duty metadata differs" (changed <> committed_raw);
        let* () = Store.begin_epoch_batch store in
        let* () = Store.set_meta store Fold.meta_key changed in
        let* () = Store.set_meta store "last_epoch" "101" in
        let* () = Lwt.pause () in
        let* visible = Store.get_meta store Fold.meta_key in
        expect "ordinary metadata read observes open batch" (visible = Some changed);
        let* during = read head in
        expect "duty snapshot ignores open batch" (during = Ok committed_raw);
        let wrong_root =
          (if ledger_root.[0] = '0' then "1" else "0")
          ^ String.sub ledger_root 1 (String.length ledger_root - 1) in
        let* wrong = read { head with ledger_state_root = Some wrong_root } in
        expect "wrong head ledger root rejected during batch" (Result.is_error wrong);
        let* () = Store.set_meta store Fold.meta_key "invalid" in
        let* during_invalid = read head in
        expect "invalid batch duty cannot replace committed duty" (during_invalid = Ok committed_raw);
        Store.abort_epoch_batch store;
        let* () = Store.set_meta store Fold.meta_key "invalid" in
        let* () = Store.set_meta store "last_epoch" "101" in
        let* () = Store.tag_epoch store 101 in
        let* ledger_root = Store.state_hash store in
        let* invalid = read { head with epoch_id = 101; ledger_state_root = Some ledger_root } in
        expect "invalid committed duty cannot yield empty state" (Result.is_error invalid);
        let* retained = read head in
        expect "captured head remains isolated from newer commits" (retained = Ok committed_raw);
        Lwt.return_unit)
        (fun () -> Store.abort_epoch_batch store; Store.close store)));
  expect "duty test storage removed" (not (Sys.file_exists data_dir))

let check_pool_loss () =
  let sample, post, retry = setup () in
  let tx = transaction 100L in
  Post.put ~retry post ~hash:"owned" tx;
  flush ();
  expect "RPC success retains ownership" (Post.pending post);
  sample.clock <- 601.;
  sample.staged <- false;
  Post.tick post;
  flush ();
  expect "pool TTL does not forget signed duty"
    (sample.staged && List.length sample.calls = 2 && Post.pending post);
  sample.head <- 101L;
  Post.put ~retry post ~hash:"replacement" { tx with nonce = 8; timestamp = 601. };
  flush ();
  expect "new reference cannot replace owned bytes" (List.length sample.calls = 2);
  fire sample 631.;
  sample.head <- 102L;
  fire sample 661.;
  expect "all retries preserve signed serialization"
    (List.length sample.calls = 4 && List.for_all (( = ) (wire tx)) sample.calls);
  sample.head <- 103L;
  fire sample 691.;
  expect "window expiry releases owner" (not (Post.pending post));
  expect "expired item is not posted" (List.length sample.calls = 4);
  Post.stop post

let check_guard_stage () =
  let sample, post, retry = setup () in
  let tx = transaction 100L in
  Post.put ~retry post ~hash:"owned" tx;
  flush ();
  sample.control <- false;
  sample.staged <- false;
  fire sample 30.;
  expect "control checked on retry"
    (sample.guards = 2 && List.length sample.calls = 1 && not sample.staged);
  expect "exit intent preserves paused ownership" (Post.pending post);
  sample.control <- true;
  sample.stage_ok <- false;
  fire sample 60.;
  expect "failed staging prevents post" (List.length sample.calls = 1 && not sample.staged);
  sample.stage_ok <- true;
  fire sample 90.;
  expect "resume re-stages exact transaction"
    (sample.staged && sample.calls = [wire tx; wire tx]);
  sample.consumed <- true;
  Post.tick post;
  expect "consumed nonce releases owner" (not (Post.pending post));
  Post.stop post

let check_retry_pace () =
  let sample, post, retry = setup () in
  sample.response <- Lwt.return_error (Post.Retry "busy");
  let tx = transaction 100L in
  Post.put ~retry post ~hash:"owned" tx;
  flush ();
  fire sample 1.;
  fire sample 3.;
  sample.clock <- 8.;
  Post.put ~retry post ~hash:"owned" tx;
  Post.tick post;
  expect "same item keeps retry pace" (List.length sample.calls = 3);
  fire sample 33.;
  sample.eligible <- false;
  fire sample 63.;
  expect "unavailable eligibility pauses post" (List.length sample.calls = 4 && Post.pending post);
  sample.eligible <- true;
  fire sample 93.;
  expect "eligibility recovery resumes exact bytes"
    (List.length sample.calls = 5 && List.for_all (( = ) (wire tx)) sample.calls);
  Post.stop post

let check_refusal () =
  let sample, post, retry = setup () in
  sample.response <- Lwt.return_error (Post.Refused "invalid");
  let tx = transaction 100L in
  Post.put ~retry post ~hash:"owned" tx;
  flush ();
  fire sample 30.;
  Post.put ~retry post ~hash:"replacement" { tx with timestamp = 30. };
  expect "refusal cannot trigger re-signing"
    (Post.pending post && List.length sample.calls = 1);
  sample.head <- 103L;
  Post.tick post;
  expect "refused reference expires" (not (Post.pending post));
  Post.stop post

let check_late_reply () =
  let sample, post, retry = setup () in
  let response, reply = Lwt.wait () in
  sample.response <- response;
  Post.put ~retry post ~hash:"owned" (transaction 100L);
  sample.head <- 103L;
  expect "expired in-flight item blocks new signing" (Post.pending post);
  Lwt.wakeup reply (Ok ());
  flush ();
  expect "completed expired attempt releases slot" (not (Post.pending post));
  sample.response <- Lwt.return_ok ();
  Post.put ~retry post ~hash:"next" (transaction 103L);
  flush ();
  expect "next reference can start" (List.length sample.calls = 2);
  Post.stop post;
  sample.clock <- 1000.;
  Post.tick post;
  expect "stop cannot dispatch" (List.length sample.calls = 2)

let check_stop_prepare () =
  let sample, post, retry = setup () in
  let release, wake = Lwt.wait () in
  let retry = { retry with Post.post = (fun ~current tx ->
    let open Lwt.Syntax in
    let* () = release in
    retry.post ~current tx)
  } in
  Post.put ~retry post ~hash:"owned" (transaction 100L);
  Post.stop post;
  Lwt.wakeup wake ();
  flush ();
  expect "shutdown during preparation prevents dispatch" (sample.calls = [])

let check_first_receipt () =
  let module K = Octra_core in
  let module D = K.Store_chaindata in
  let module F = Octra_node_runtime.First_ready in
  let pubkey = Base64.encode_exn (String.make 32 'k') and chain = "test" in
  let base = transaction 1L in
  let msg fields = Some (Yojson.Safe.to_string (`Assoc fields)) in
  let bond nonce = {base with nonce; op_type = Tx.ValidatorBond; to_ = K.Validator_registry.escrow_address;
    message = msg ["consensus_pubkey", `String pubkey; "proof", `String "proof"]} in
  let registration nonce at = {base with nonce; message = msg ["consensus_pubkey", `String pubkey;
    "chain_id", `String chain; "config_hash", `String (String.make 64 '2');
    "state_root", `String (String.make 64 '3'); "head_epoch", `String at; "catchup_head_epoch", `String at]} in
  let ready = registration 3 "2" in
  let pay = {base with nonce = 2; op_type = Tx.Standard; to_ = "recipient"; message = None} in
  let add db epoch txs =
    let start = D.next_txid db in
    D.begin_batch db;
    List.iter (fun (tx : Tx.t) -> D.save_tx db ~hash:(Tx.hash tx) ~epoch_id:epoch
      ~from_addr:tx.from ~to_addr:tx.to_ ~tx_json:(wire tx) ~op_type:(Tx.op_type_to_string tx.op_type)
      ~message:(Option.value ~default:"" tx.message) ~encrypted_data:"") txs;
    D.set_epoch db {K.Epochlog.empty_epoch_header with id = epoch; start_txid = start; tx_count = List.length txs};
    D.commit_batch db in
  let pending ?(unmarked = fun _ _ -> Ok false) db epoch bond nonce =
    let head = K.Head_manifest.{schema_version; generation = epoch; epoch_id = epoch; state_root = "";
      ledger_state_root = None; irmin_commit = None; txid_hi = Int64.pred (D.next_txid db);
      txlog_seg = None; txlog_off = None; epochlog_off = None; commit_id = ""; ts = 0.;
      quorum_cert_hash = None; epoch_index_hash = None; epoch_index_root = None} in
    F.pending ~unmarked db ~head ~chain ~address:base.from ~pubkey ~bond ~nonce in
  (try Unix.mkdir "runtime_data" 0o755 with Unix.Unix_error (Unix.EEXIST, _, _) -> ());
  let dir = test_directory 0 in
  Fun.protect ~finally:(fun () -> remove_tree dir) (fun () ->
    let opened f = let db = D.open_chaindata (Filename.concat dir "chain") in
      Fun.protect ~finally:(fun () -> D.close db) (fun () -> f db) in
    opened (fun db ->
      add db 1 [bond 1];
      expect "waiting bond without Ready" (pending db 1 1L 1 = Ok true);
      expect "missing outgoing nonce refuses" (Result.is_error (pending db 1 1L 2));
      add db 2 [pay; {ready with from = "other"}];
      expect "payments and inbound Ready do not consume waiting bond" (pending db 2 1L 2 = Ok true);
      add db 3 [ready];
      expect "included Ready consumes waiting bond" (pending db 3 1L 3 = Ok false);
      let missed at (r : K.Validator_registry.ready_payload) =
        Ok (at = 3L && r.head_epoch = 2L && r.consensus_pubkey_b64 = pubkey) in
      expect "unmarked inclusion can register after participation"
        (pending ~unmarked:missed db 3 1L 3 = Ok true);
      expect "unreadable participation does not authorize registration"
        (Result.is_error (pending ~unmarked:(fun _ _ -> Error "no state") db 3 1L 3));
      expect "missing spend after Ready cannot authorize registration"
        (Result.is_error (pending ~unmarked:missed db 3 1L 4));
      D.fsync db);
    opened (fun db ->
      for height = 4 to 53 do
        add db height [];
        expect "50 committed heads after restart do not repeat Ready" (pending db height 1L 3 = Ok false)
      done;
      add db 54 [registration 4 "52"];
      expect "last included registration decides after earlier unmarked Ready"
        (pending ~unmarked:(fun at _ -> Ok (at = 3L)) db 54 1L 4 = Ok false);
      add db 55 [bond 5];
      expect "previous Ready does not suppress a new bond" (pending db 55 55L 5 = Ok true)));
  expect "all permitted inclusion heights must qualify" (not (F.delivery ~head:10L ~allowed:((<>) 13L)));
  expect "full participation throughout delivery" (F.delivery ~head:10L ~allowed:(fun _ -> true))

let () =
  check_first_receipt ();
  check_window ();
  check_enrollment ();
  check_membership ();
  check_refresh_gate ();
  check_head_root ();
  check_duty_state ();
  check_pool_loss ();
  check_guard_stage ();
  check_retry_pace ();
  check_refusal ();
  check_late_reply ();
  check_stop_prepare ()