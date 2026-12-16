(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module C = Octra_node_runtime.Consensus_bundle_cache
module Transaction = Octra_core.Transaction
module C_types = Octra_consensus.C_types
module C_engine = Octra_consensus.C_engine
module C_hash = Octra_consensus.C_hash

let fail msg =
  failwith ("test_bundle_cache: " ^ msg)

let expect label cond =
  if not cond then fail label

let tx ?message ?(op_type = Transaction.Standard) nonce =
  let module Ed = Mirage_crypto_ec.Ed25519 in
  let seed = String.make 32 'b' in
  let key = Ed.priv_of_octets seed |> Result.get_ok in
  let public = Ed.(pub_of_priv key |> pub_to_octets) |> Base64.encode_exn in
  Octra_core.Tx_signature.sign (Network "octra-test") Transaction.{
    from = Octra_core.Crypto.Address.address_from_pubkey public;
    to_ = "oct_receiver";
    amount = Z.of_int 1;
    nonce;
    ou = Z.of_int 1_000;
    timestamp = 1.0;
    signature = "";
    public_key = Some public;
    message;
    op_type;
    encrypted_data = None;
  } (Base64.encode_exn seed)

let header epoch_id =
  C_types.{
    proto_version = C_types.proto_version_current;
    chain_id = "octra-test";
    epoch_id;
    prev_state_root = String.make 32 '\xaa';
    tx_list_hash = String.make 32 '\xbb';
    receipt_root = C_hash.receipt_root [];
    proposed_state_root = String.make 32 '\xcc';
    parent_commit_hash = Octra_net.Hash_domain.nil_hash;
    creator_addr = "oct7xCozDD9JEsbeVpo5C7HXp2BJbKqfmNUHmDDCCTtWcGb";
    txid_hi = 0L;
    ts = 0.0;
  }

let empty_header epoch_id =
  C_types.{
    (header epoch_id) with
    tx_list_hash = C_engine.tx_list_hash_for_header [];
    receipt_root = C_hash.receipt_root [];
  }

let raw_of_tx tx =
  ([Transaction.hash tx], [Yojson.Safe.to_string (Transaction.to_yojson tx)], [])

let test_store_cached_and_stats () =
  let cache = C.create ~cap:4 in
  let tx = tx 1 in
  expect "store no summary" (C.store cache ~pid:"p1" ~tx_hashes:[Transaction.hash tx] ~txs:[tx] ~receipts_json:[] = None);
  begin
  match C.cached cache "p1" with
  | C.Cached bundle ->
    expect "cached hash" (bundle.C.tx_hashes = [Transaction.hash tx]);
    expect "cached txs" (bundle.C.txs = [tx]);
    expect "cached receipts" (bundle.C.receipts_json = [])
  | C.Missing -> fail "cached missing"
  | C.Decode_error e -> fail ("cached decode error " ^ e)
  end;
  let stats = C.stats cache in
  expect "stats stores" (stats.C.stores = 1);
  expect "stats hits" (stats.C.hits = 1);
  expect "stats misses" (stats.C.misses = 0)

let test_peek_does_not_count () =
  let cache = C.create ~cap:4 in
  let tx = tx 1 in
  let _ = C.store cache ~pid:"p1" ~tx_hashes:[Transaction.hash tx] ~txs:[tx] ~receipts_json:[] in
  let before = C.stats cache in
  expect "peek found" (Option.is_some (C.peek_raw cache "p1"));
  let after = C.stats cache in
  expect "peek hits unchanged" (before.C.hits = after.C.hits);
  expect "peek misses unchanged" (before.C.misses = after.C.misses)

let test_lookup_counts_and_evicts () =
  let cache = C.create ~cap:1 in
  let tx1 = tx 1 in
  let tx2 = tx 2 in
  let _ = C.store cache ~pid:"p1" ~tx_hashes:[Transaction.hash tx1] ~txs:[tx1] ~receipts_json:[] in
  let _ = C.store cache ~pid:"p2" ~tx_hashes:[Transaction.hash tx2] ~txs:[tx2] ~receipts_json:[] in
  expect "p1 evicted" (C.lookup_raw cache "p1" = None);
  expect "p2 present" (Option.is_some (C.lookup_raw cache "p2"));
  let stats = C.stats cache in
  expect "evictions" (stats.C.evictions = 1);
  expect "cache size" (stats.C.cache_size = 1);
  expect "hits" (stats.C.hits = 1);
  expect "misses" (stats.C.misses = 1)

let test_shared_count () =
  let cache =
    C.create_with_limits
      ~cap:4
      ~check_limit:1_000_000
      ~shared_cap:2
      ~shared_limit:(32 * 1024 * 1024)
  in
  let first = tx 1 in
  let second = tx 2 in
  let third = tx 3 in
  let first_hash = Transaction.hash first in
  let second_hash = Transaction.hash second in
  let third_hash = Transaction.hash third in
  expect "shared first pair"
    (C.share cache [first; second] = [first_hash; second_hash]);
  expect "shared first found" (C.find_shared cache first_hash = Some first);
  expect "shared repeat announced" (C.share cache [first] = [first_hash]);
  expect "shared third announced" (C.share cache [third] = [third_hash]);
  expect "shared oldest evicted" (C.find_shared cache first_hash = None);
  expect "shared second retained" (C.find_shared cache second_hash = Some second);
  expect "shared third retained" (C.find_shared cache third_hash = Some third)

let test_shared_txs_byte_limit () =
  let item = tx 4 in
  let bytes =
    Yojson.Safe.to_string (Transaction.to_yojson item)
    |> String.length
  in
  let exact = C.create_with_limits ~cap:4 ~check_limit:1_000_000 ~shared_cap:2 ~shared_limit:bytes in
  let short =
    C.create_with_limits ~cap:4 ~check_limit:1_000_000 ~shared_cap:2 ~shared_limit:(bytes - 1)
  in
  let hash = Transaction.hash item in
  expect "shared exact retained" (C.share exact [item] = [hash]);
  expect "shared oversized refused" (C.share short [item] = []);
  expect "shared oversized missing" (C.find_shared short hash = None)

let test_decode_and_parse_txs () =
  let tx = tx ~message:"payload" 1 in
  let raw = raw_of_tx tx in
  begin
    match C.parse_txs raw with
    | Ok [parsed] -> expect "parse tx" (parsed = tx)
    | Ok _ -> fail "parse count"
    | Error e -> fail ("parse error " ^ e)
  end;
  begin
    match C.decode raw with
    | Ok bundle -> expect "decode tx" (bundle.C.txs = [tx])
    | Error e -> fail ("decode error " ^ e)
  end;
  match C.decode (["bad"], [Yojson.Safe.to_string (Transaction.to_yojson tx)], []) with
  | Ok _ -> fail "bad hash accepted"
  | Error e -> expect "bad hash reason" (e = "bundle tx hash mismatch")

let test_oversized_bundle_rejected () =
  let item = tx ~message:(String.make 257 'm') 1 in
  let raw = raw_of_tx item in
  expect "oversized parse rejected" (Result.is_error (C.parse_txs raw));
  expect "oversized decode rejected" (Result.is_error (C.decode raw))

let test_fee_members () =
  let module T = Transaction in
  let module B = Octra_node_runtime.Consensus_bundle_validation in
  let simple = tx 1 in
  let order = {simple with T.op_type = T.ProgramExec; nonce = 2;
    ou = T.{max_fee = Z.of_int 6500; vm_budget = Z.of_int 2000}} in
  let inputs = [T.Exact simple; T.Budgeted order] in
  let ids = List.map T.request_id inputs in
  let wires = List.map (fun item -> Yojson.Safe.to_string (T.request_wire item)) inputs in
  let raw_ids = List.map (fun id -> Digestif.SHA256.(to_raw_string (of_hex id))) ids in
  let head = {(header 11L) with tx_list_hash = C_engine.tx_list_hash_for_header raw_ids} in
  let record = Octra_consensus.C_driver.{responder_addr = simple.from; tx_hashes = raw_ids; txs_json = wires; receipts_json = []} in
  expect "ordered fee members" (B.members ~hashes:ids wires = Ok inputs && List.hd ids = T.hash simple);
  expect "reordered fee members" (B.members ~hashes:ids (List.rev wires) = Error "bundle tx hash mismatch");
  expect "fee member count" (B.members ~hashes:ids (List.tl wires) = Error "bundle length mismatch");
  let reason = "fee order requires metered execution" in
  expect "fee body executed as exact" (C.decode (ids, wires, []) = Error reason
    && B.finalized ~header:head record = Error reason && B.proposal ~header:head ~expected_hashes:ids record = Error reason);
  expect "proposal and member list differ" (B.proposal ~header:head ~expected_hashes:ids
    {record with tx_hashes = List.rev raw_ids} = Error "bundle tx hash mismatch");
  let exact = T.request_wire (T.Exact simple) |> Yojson.Safe.Util.to_assoc in
  let mixed = `Assoc (("max_fee", `String "6500") :: exact) |> Yojson.Safe.to_string in
  expect "ambiguous member lost its fee" (Result.is_error (C.decode ([T.hash simple], [mixed], [])))

let test_nonfinite_time () =
  let module T = Transaction in
  let module B = Octra_node_runtime.Consensus_bundle_validation in
  let simple = tx 1 in
  let order = {simple with T.op_type = T.ProgramExec; nonce = 2;
    ou = T.{max_fee = Z.of_int 6500; vm_budget = Z.of_int 2000}} in
  List.iter (fun request ->
    let id = T.request_id request in
    let valid = Yojson.Safe.to_string (T.request_wire request) in
    expect "finite bundle member" (B.members ~hashes:[id] [valid] = Ok [request]);
    List.iter (fun timestamp ->
      let fields = T.request_wire request |> Yojson.Safe.Util.to_assoc in
      let json = `Assoc (List.map (function
        | "timestamp", _ -> "timestamp", `Float timestamp
        | field -> field) fields) in
      let module P = Octra_core.Tx_payload in
      expect "nonfinite time parsed"
        (P.read_request ~exact:P.decode_final json = Error "transaction time is not finite"))
      [Float.nan; Float.infinity; Float.neg_infinity])
    [T.Exact simple; T.Budgeted order]

let test_bundle_retry () =
  let module B = Octra_node_runtime.Consensus_bundle_validation in
  let module F = Octra_node_runtime.Consensus_bundle_fetch in
  let module J = Octra_node_runtime.Consensus_finality_journal in
  let item = tx 1 in
  let id = Transaction.hash item in
  let raw = Digestif.SHA256.(to_raw_string (of_hex id)) in
  let head = {(header 11L) with tx_list_hash = C_engine.tx_list_hash_for_header [raw]} in
  let good = Octra_consensus.C_driver.{responder_addr = "second"; tx_hashes = [raw];
    txs_json = [Transaction.request_bytes (Exact item)]; receipts_json = []} in
  let bad = {good with responder_addr = "first"; txs_json = ["{"]} in
  let nested = {bad with txs_json = ["[[[[]]]]"]} in
  expect "reader stack exhaustion" (Result.is_error (B.read_response (fun () -> raise Stack_overflow)));
  expect "reader memory exhaustion" (try ignore (B.read_response (fun () -> raise Out_of_memory)); false
    with Out_of_memory -> true);
  expect "nested non-object member" (Result.is_error (B.members ~hashes:[id] nested.txs_json));
  let stored = ref None in
  let deps = F.{
    cached_bundle = (fun () -> Option.is_some !stored);
    header_has_empty_bundle = (fun () -> false);
    store_empty_bundle = (fun () -> fail "unexpected empty response");
    validate_bundle = (fun r -> B.finalized ~header:head r |> Result.to_option
      |> Option.map (fun (b : B.accepted) -> J.{tx_hashes = b.tx_hashes;
        txs = List.map (fun tx -> Transaction.Exact tx) b.txs; receipts_json = b.receipts_json}));
    query_bundle = (fun ~validate -> Lwt.return (List.find_opt validate [bad; nested; good]));
    store_accepted_bundle = (fun peer -> stored := Some (peer.responder_addr, peer.bundle.txs))} in
  expect "invalid proposal response" (Result.is_error (B.proposal ~header:head ~expected_hashes:[id] bad));
  expect "second peer recovered body" (Lwt_main.run (F.ensure_finalized deps ~epoch_id:head.epoch_id) = F.Finalized_ready
    && !stored = Some ("second", [Transaction.Exact item]))

let test_summary_tick () =
  let cache = C.create ~cap:128 in
  let rec loop last = function
    | 51 -> last
    | n ->
      let tx = tx n in
      let next =
        C.store cache
          ~pid:("p" ^ string_of_int n)
          ~tx_hashes:[Transaction.hash tx]
          ~txs:[tx]
          ~receipts_json:[]
      in
      loop next (n + 1)
  in
  match loop None 1 with
  | Some stats ->
    expect "summary stores" (stats.C.stores = 50);
    expect "summary size" (stats.C.cache_size = 50)
  | None -> fail "summary missing"

let test_log_empty () =
  let cache = C.create ~cap:4 in
  let tx = tx 7 in
  C.store_with_log cache
    ~pid:"p7"
    ~tx_hashes:[Transaction.hash tx]
    ~txs:[tx]
    ~receipts_json:[];
  begin
    match C.cached_with_log cache "p7" with
    | Some bundle ->
      expect "logged cached tx" (bundle.C.txs = [tx]);
      expect "logged cached receipts" (bundle.C.receipts_json = [])
    | None -> fail "logged cached missing"
  end;
  let bad_pid = String.make 32 '\x07' in
  C.store_with_log cache
    ~pid:bad_pid
    ~tx_hashes:["bad"]
    ~txs:[tx]
    ~receipts_json:[];
  expect "bad cached helper" (C.cached_with_log cache bad_pid = None);
  let empty = empty_header 9L in
  let non_empty = header 10L in
  expect "receipt root matches" (C.receipt_root_matches empty []);
  expect "receipt root mismatch" (not (C.receipt_root_matches empty ["{}"]));
  expect "empty header" (C.header_has_empty_bundle empty);
  expect "non-empty header" (not (C.header_has_empty_bundle non_empty));
  C.store_empty_header_with_log cache empty;
  match C.cached_with_log cache (C_hash.proposal_id empty) with
  | Some bundle ->
    expect "empty stored hashes" (bundle.C.tx_hashes = []);
    expect "empty stored txs" (bundle.C.txs = []);
    expect "empty stored receipts" (bundle.C.receipts_json = [])
  | None -> fail "empty bundle missing"

let test_node_runtime () =
  let cache = C.create ~cap:4 in
  let runtime = C.node_runtime cache in
  let tx = tx 11 in
  let hash = Digestif.SHA256.(to_raw_string (of_hex (Transaction.hash tx))) in
  let body = {(header 11L) with tx_list_hash = C_engine.tx_list_hash_for_header [hash]} in
  runtime.C.store_bundle
    ~proposal_id:(C_hash.proposal_id body)
    ~tx_hashes:[Transaction.hash tx]
    ~txs:[tx]
    ~receipts_json:[];
  begin
    match runtime.cached_bundle body with
    | Some (_tx_hashes, txs, _receipts_json) ->
      expect "runtime cached tx" (txs = [tx]);
      expect "runtime raw" (Option.is_some (runtime.lookup_raw (C_hash.proposal_id body)))
    | None -> fail "runtime cached missing"
  end;
  List.iter (fun changed ->
    let pid = C_hash.proposal_id changed in
    runtime.store_bundle ~proposal_id:pid ~tx_hashes:[Transaction.hash tx] ~txs:[tx] ~receipts_json:[];
    expect "other signed root accepted" (Option.is_none (runtime.cached_bundle changed));
    let wait = runtime.wait_bundle changed in
    expect "other signed root woke reader" (Lwt.is_sleeping wait);
    Lwt.cancel wait) [{body with tx_list_hash = (empty_header 11L).tx_list_hash};
      {body with receipt_root = C_hash.receipt_root ["other"]}];
  let empty = empty_header 12L in
  expect "runtime empty header" (runtime.header_has_empty_bundle empty);
  expect "runtime receipt root" (runtime.receipt_root_matches empty []);
  runtime.store_empty_bundle empty;
  expect "runtime empty cached"
    (Option.is_some (runtime.cached_bundle empty));
  runtime.store_empty_proposal ~proposal_id:"empty-pid";
  expect "runtime empty proposal"
    (Option.is_some (runtime.lookup_raw "empty-pid"))

let test_body_memo () =
  let module B = Octra_node_runtime.Consensus_bundle_validation in
  let cache = C.create ~cap:2 in
  let runtime = C.node_runtime cache in
  let item = tx 41 in
  let hash = Digestif.SHA256.(to_raw_string (of_hex (Transaction.hash item))) in
  let head = {(header 41L) with tx_list_hash = C_engine.tx_list_hash_for_header [hash]} in
  let pid = C_hash.proposal_id head in
  let save tx_hashes = runtime.C.store_bundle ~proposal_id:pid ~tx_hashes ~txs:[item] ~receipts_json:[] in
  let read () = Option.get (C.cached_header cache head) in
  save [Transaction.hash item];
  let first = read () in
  expect "body validated on each lookup" (read () == first);
  save [Transaction.hash item];
  expect "same body lost its check" (read () == first);
  let bundle = runtime.cached_bundle head in
  let saved = runtime.saved_members head in
  let repeated = runtime.saved_members head in
  begin match bundle, saved, repeated with
  | Some (_, txs, _), Some (_, ([Transaction.Exact member] as members), _), Some (_, again, _) ->
    expect "runtime body validated again" (txs == first.B.txs);
    expect "members validated the body again" (member == List.hd first.B.txs);
    expect "members validated again" (again == members)
  | _ -> fail "checked body missing"
  end;
  save ["bad"];
  expect "replaced body kept its check" (C.cached_header cache head = None && C.cached_header cache head = None);
  expect "replaced members kept their check" (runtime.saved_members head = None);
  save [Transaction.hash item];
  let second = read () in
  expect "new body reused the old check" (second != first && second = first);
  List.iter (fun pid -> ignore (C.store cache ~pid ~tx_hashes:[] ~txs:[] ~receipts_json:[])) ["other-1"; "other-2"];
  expect "evicted body still checked" (C.cached_header cache head = None);
  save [Transaction.hash item];
  expect "evicted check returned" (read () != second);
  let legacy = {head with proto_version = C_types.proto_version_parent_legacy} in
  let other = {legacy with parent_commit_hash = String.make 32 '\x01'} in
  expect "legacy headers differ in proposal" (C_hash.proposal_id legacy = C_hash.proposal_id other);
  runtime.store_bundle ~proposal_id:(C_hash.proposal_id legacy) ~tx_hashes:[Transaction.hash item] ~txs:[item] ~receipts_json:[];
  let kept = Option.get (C.cached_header cache legacy) in
  expect "other header reused the check" (Option.get (C.cached_header cache other) != kept)

let test_finalized_check () =
  let module Apply = Octra_node_runtime.Consensus_finalized_apply in
  let module J = Octra_node_runtime.Consensus_finality_journal in
  let module G = Octra_core.Rule_graph in
  let item = tx 51 in
  let hash = Digestif.SHA256.(to_raw_string (of_hex (Transaction.hash item))) in
  let head = {(header 51L) with tx_list_hash = C_engine.tx_list_hash_for_header [hash]} in
  let final = C_types.{chain_id = head.chain_id; epoch_id = head.epoch_id; commit_round = 0; header = head;
    proposal_id = C_hash.proposal_id head; precommits = []; parent_commit = None} in
  let members = C_engine.make_validator_set [C_types.{address = "val0"; pubkey = String.make 32 'k'}] in
  let graph () = G.create ~chain_id:"octra-test" ~root_at:(fun _ -> G.Missing) in
  let first = graph () and second = graph () in
  let saved ?rules () =
    let cache = C.create ~cap:4 in
    let runtime = C.node_runtime ?rules cache in
    runtime.C.store_bundle ~proposal_id:final.proposal_id ~tx_hashes:[Transaction.hash item] ~txs:[item] ~receipts_json:[];
    expect "unchecked body held a check" (runtime.checked_members ~rules head = None);
    expect "stored body refused" (Option.is_some (runtime.saved_members head));
    runtime in
  let finalized ?rules runtime cached =
    let checks = ref 0 and persisted = ref [] in
    let check ?rules final bundle = incr checks; J.validate_bundle ?rules final bundle in
    let deps = Apply.{
      check_finality = ignore; finish_applied = (fun _ -> false); write_finality = ignore;
      persist_finality_certificate = (fun ~validator_set:_ value -> value); store_proposer = ignore;
      persist_finality_bundle = (fun final bundle -> match check ?rules final bundle with
        | Ok () -> persisted := bundle :: !persisted
        | Error why -> fail why);
      chaos_after_finality_log = ignore;
      cached_bundle_data = cached;
      checked_bundle_data = runtime.C.checked_members;
      check_bundle = check;
      header_has_empty_bundle = (fun _ -> false);
      store_empty_bundle = (fun _ -> fail "unexpected empty bundle");
      query_bundle = (fun _ ~validate:_ -> fail "unexpected bundle query");
      store_accepted_bundle = (fun ~proposal_id:_ _ -> fail "unexpected peer bundle");
      sleep = (fun _ -> fail "unexpected bundle wait");
      range_bundle = (fun _ ~timeout:_ -> fail "unexpected bundle range");
      bundle_wait_timeout_seconds = 1.;
      bundle_wait_expired = (fun ~epoch_id:_ -> fail "unexpected bundle expiry");
      post_finalize = (fun ~epoch_id:_ ~proposed_root:_ -> Lwt.return Octra_node_runtime.Consensus_post_finalize.Applied)} in
    let result = Lwt_main.run (Apply.run ?rules deps ~validator_set:members final) in
    expect "finalized apply did not finish" (result = Octra_node_runtime.Consensus_post_finalize.Applied);
    expect "finalized bundle not persisted once" (match !persisted with
      | [bundle] -> bundle.J.tx_hashes = [Transaction.hash item] && bundle.txs = [Transaction.Exact item]
      | _ -> false);
    !checks in
  let copied runtime header = Option.map (fun (hashes, txs, receipts) ->
    List.map Fun.id hashes, List.map Fun.id txs, List.map Fun.id receipts) (runtime.C.saved_members header) in
  let plain = saved () in
  expect "memo body validated again before persist" (finalized plain plain.saved_members = 1);
  expect "copied body not validated" (finalized plain (copied plain) = 3);
  let ruled = saved ~rules:first () in
  expect "memo body under the same rules validated again" (finalized ~rules:first ruled ruled.saved_members = 1);
  expect "memo body under other rules not validated" (finalized ~rules:second ruled ruled.saved_members = 3);
  expect "memo body without rules served other rules" (finalized ~rules:first plain plain.saved_members = 3);
  expect "rules memo served a body without rules" (finalized ruled ruled.saved_members = 3);
  ruled.store_bundle ~proposal_id:final.proposal_id ~tx_hashes:["other"] ~txs:[item] ~receipts_json:[];
  expect "replaced body kept its check" (ruled.checked_members ~rules:(Some first) head = None)

let test_frozen_prune () =
  let cache = C.create ~cap:4 in
  let old_header = header 1L in
  let new_header = header 3L in
  C.freeze cache "old" C.{ header = old_header; tx_hashes = []; txs = []; receipts_json = [] };
  C.freeze cache "new" C.{ header = new_header; tx_hashes = []; txs = []; receipts_json = [] };
  expect "old found" (Option.is_some (C.find_frozen cache "old"));
  expect "new found" (Option.is_some (C.find_frozen cache "new"));
  C.prune_frozen cache ~finalized_epoch:1L;
  expect "old pruned" (C.find_frozen cache "old" = None);
  expect "new kept" (Option.is_some (C.find_frozen cache "new"));
  expect "freeze key" (C.freeze_key ~epoch_id:3L ~round:2 = "3:2")

let ready_batch items =
  Octra_core.Preverify_worker.{
    ready = List.map (fun tx -> { tx; receipt = None }) items;
    skipped = [];
  }

let run_preverify_for ?epoch cache ~purpose ~state_root txs verify =
  C.run_preverify_once
    ?epoch
    cache
    ~purpose
    ~state_root
    ~tx_hashes:(List.map Transaction.hash txs)
    ~txs
    (fun _ txs -> verify txs)

let run_preverify cache ~state_root txs verify =
  run_preverify_for cache ~purpose:C.Build_proposal ~state_root txs verify

let test_check_reuse () =
  let cache = C.create ~cap:4 in
  let first = tx 21 in
  let second = tx 22 in
  let calls = Hashtbl.create 2 in
  let verify txs =
    List.iter
      (fun tx ->
        let hash = Transaction.hash tx in
        let count = Option.value ~default:0 (Hashtbl.find_opt calls hash) in
        Hashtbl.replace calls hash (count + 1))
      txs;
    Lwt.return (ready_batch txs)
  in
  let run state_root txs =
    run_preverify cache ~state_root txs verify
    |> Lwt_main.run
  in
  let initial = run "state-a" [first] in
  let grown = run "state-a" [first; second] in
  expect "initial ready" (Octra_core.Preverify_worker.txs initial = [first]);
  expect "grown ready order"
    (Octra_core.Preverify_worker.txs grown = [first; second]);
  expect "first item reused"
    (Hashtbl.find calls (Transaction.hash first) = 1);
  expect "second item verified once"
    (Hashtbl.find calls (Transaction.hash second) = 1);
  let _ = run "state-b" [first; second] in
  expect "new state verifies first"
    (Hashtbl.find calls (Transaction.hash first) = 2);
  expect "new state verifies second"
    (Hashtbl.find calls (Transaction.hash second) = 2)

let test_check_cancel () =
  let cache = C.create ~cap:4 in
  let item = tx 23 in
  let calls = ref 0 in
  let pending, resolve = Lwt.wait () in
  let verify _ =
    incr calls;
    pending
  in
  let first = run_preverify cache ~state_root:"state-a" [item] verify in
  let second = run_preverify cache ~state_root:"state-a" [item] verify in
  Lwt.cancel first;
  Lwt.wakeup_later resolve (ready_batch [item]);
  let batch = Lwt_main.run second in
  expect "cancelled waiter preserved job" (!calls = 1);
  expect "second waiter completed"
    (Octra_core.Preverify_worker.txs batch = [item])

let test_check_owner () =
  let cache = C.create ~cap:4 in
  let item = tx 23 in
  let pending, _ = Lwt.task () in
  let first = run_preverify cache ~state_root:"state-a" [item] (fun _ -> pending) in
  Lwt.cancel first;
  expect "unowned check survived cancellation" (Lwt.state pending = Lwt.Fail Lwt.Canceled);
  let calls = ref 0 in
  let second = run_preverify cache ~state_root:"state-a" [item] (fun _ ->
    incr calls; Lwt.return (ready_batch [item])) |> Lwt_main.run in
  expect "cancelled check retained in cache" (!calls = 1);
  expect "replacement check differs" (Octra_core.Preverify_worker.txs second = [item])

let test_check_retry () =
  let cache = C.create ~cap:4 in
  let item = tx 24 in
  let calls = ref 0 in
  let verify txs =
    incr calls;
    if !calls = 1 then Lwt.fail_with "expected failure"
    else Lwt.return (ready_batch txs)
  in
  begin
    try
      run_preverify cache ~state_root:"state-a" [item] verify
      |> Lwt_main.run
      |> ignore;
      fail "preverify failure accepted"
    with Failure reason ->
      expect "preverify failure reason" (reason = "expected failure")
  end;
  let batch =
    run_preverify cache ~state_root:"state-a" [item] verify
    |> Lwt_main.run
  in
  expect "failed job retried" (!calls = 2);
  expect "retry completed"
    (Octra_core.Preverify_worker.txs batch = [item])

let test_check_defer () =
  let cache = C.create ~cap:4 in
  let item = tx 28 in
  let calls = ref 0 in
  let verify txs =
    incr calls;
    if !calls = 1 then
      Lwt.return
        Octra_core.Preverify_worker.{
          ready = [];
          skipped = [{ tx = item; reason = "pending"; kind = Deferred }];
        }
    else
      Lwt.return (ready_batch txs)
  in
  let first =
    run_preverify cache ~state_root:"state-a" [item] verify
    |> Lwt_main.run
  in
  expect "deferred item omitted"
    (Octra_core.Preverify_worker.txs first = []);
  let second =
    run_preverify cache ~state_root:"state-a" [item] verify
    |> Lwt_main.run
  in
  expect "deferred item retried" (!calls = 2);
  expect "retried item ready"
    (Octra_core.Preverify_worker.txs second = [item])

let test_check_roles () =
  let cache = C.create ~cap:4 in
  let item = tx 29 in
  let build_calls = ref 0 in
  let validate_calls = ref 0 in
  let build_verify txs =
    incr build_calls;
    Lwt.return (ready_batch txs)
  in
  let validate_verify txs =
    incr validate_calls;
    Lwt.return (ready_batch txs)
  in
  run_preverify_for cache
    ~purpose:C.Build_proposal
    ~state_root:"state-a"
    [item]
    build_verify
  |> Lwt_main.run
  |> ignore;
  run_preverify_for cache
    ~purpose:C.Validate_proposal
    ~state_root:"state-a"
    [item]
    validate_verify
  |> Lwt_main.run
  |> ignore;
  expect "builder job ran once" (!build_calls = 1);
  expect "validator used its own role" (!validate_calls = 1)

let test_check_epoch () =
  let cache = C.create ~cap:4 and item = tx 31 and calls = ref 0 in
  let verify txs = incr calls; Lwt.return (ready_batch txs) in
  let run epoch =
    run_preverify_for ~epoch cache ~purpose:C.Validate_proposal ~state_root:"parent" [item] verify
    |> Lwt_main.run |> Octra_core.Preverify_worker.txs in
  List.iter (fun (epoch, expected) ->
    expect "epoch check changed the selected item" (run epoch = [item]);
    expect "epoch check reused another height" (!calls = expected))
    [0, 1; 1, 2; 1, 2; 2, 3; 0, 3]

let test_circle_isolation () =
  let cache = C.create ~cap:4 in
  let circle = tx ~op_type:Transaction.CircleCall 25 in
  let light = tx 26 in
  let calls = Hashtbl.create 2 in
  let verify txs =
    List.iter
      (fun tx ->
        let hash = Transaction.hash tx in
        Hashtbl.replace calls hash true)
      txs;
    Lwt.return (ready_batch txs)
  in
  let batch =
    run_preverify cache ~state_root:"state-a" [circle; light] verify
    |> Lwt_main.run
  in
  expect "circle isolated"
    (Octra_core.Preverify_worker.txs batch = [circle]);
  expect "light verification skipped"
    (not (Hashtbl.mem calls (Transaction.hash light)));
  match batch.Octra_core.Preverify_worker.skipped with
  | [item] ->
    expect "circle isolation reason"
      (item.reason = "circle_receipt_snapshot_isolation")
  | _ -> fail "circle isolation skip missing"

let test_check_hash () =
  let cache = C.create ~cap:4 in
  let item = tx 27 in
  let task =
    C.run_preverify_once
      cache
      ~purpose:C.Build_proposal
      ~state_root:"state-a"
      ~tx_hashes:["wrong"]
      ~txs:[item]
      (fun _ txs -> Lwt.return (ready_batch txs))
  in
  try
    Lwt_main.run task |> ignore;
    fail "preverify hash mismatch accepted"
  with Failure reason ->
    expect "preverify hash mismatch reason"
      (reason = "consensus preverify hash mismatch")

let small_cache ~check_limit =
  C.create_with_limits ~cap:4096 ~check_limit
    ~shared_cap:2 ~shared_limit:4096

let test_text_sharing () =
  let cache = C.create ~cap:2 in
  let item = tx ~message:(String.make 131_072 'x') 7 in
  let save cache pid value =
    ignore (C.store cache ~pid ~tx_hashes:[Transaction.hash value]
      ~txs:[value] ~receipts_json:[String.make 131_072 'r'])
  in
  let observe () =
    save cache "first" item;
    save cache "second" item;
    let first = Option.get (C.peek_raw cache "first") in
    let second = Option.get (C.peek_raw cache "second") in
    expect "shared bundle bytes unchanged" (first = second);
    let _, first_txs, first_receipts = first in
    let _, second_txs, second_receipts = second in
    expect "transaction text shared" (List.hd first_txs == List.hd second_txs);
    expect "receipt text shared" (List.hd first_receipts == List.hd second_receipts);
    let other = C.create ~cap:2 in
    save other "first" item;
    let _, other_txs, _ = Option.get (C.peek_raw other "first") in
    expect "text owner isolated" (List.hd first_txs != List.hd other_txs);
    let weak = Weak.create 1 in
    Weak.set weak 0 (Some (List.hd first_txs));
    weak
  in
  let weak = observe () in
  save cache "third" (tx 8);
  save cache "fourth" (tx 9);
  Gc.full_major ();
  expect "unreferenced text released" (Weak.get weak 0 = None);
  expect "text eviction policy retained" ((C.stats cache).evictions = 2);
  expect "current text retained" (Option.is_some (C.peek_raw cache "fourth"))

let test_cache_bytes () =
  let cache = C.create ~cap:2 in
  let put pid size =
    C.store cache ~pid ~tx_hashes:[] ~txs:[]
      ~receipts_json:[String.make size 'a'] |> ignore
  in
  put "first" 1024;
  let first = (C.stats cache).cache_bytes in
  put "first" 1024;
  expect "replacement accounting" ((C.stats cache).cache_bytes = first);
  put "second" 16384;
  expect "both bundles retained" ((C.stats cache).cache_size = 2);
  expect "bytes accounted" ((C.stats cache).cache_bytes > first + 16384);
  put "third" 1024;
  expect "count eviction retained" (C.peek_raw cache "first" = None);
  expect "large bundle available" (Option.is_some (C.peek_raw cache "second"));
  expect "fifo tracks live entries"
    ((C.stats cache).fifo_size = (C.stats cache).cache_size)

let test_check_bytes () =
  let cache = small_cache ~check_limit:8192 in
  let calls = ref 0 in
  let verify items = incr calls; Lwt.return (ready_batch items) in
  let run item =
    run_preverify cache ~state_root:"root" [item] verify |> Lwt_main.run
  in
  for index = 1 to 100 do
    let item = tx ~message:(String.make 1024 'b') index in
    let result = run item in
    expect "result preserved" (Octra_core.Preverify_worker.txs result = [item]);
    expect "check byte budget" ((C.stats cache).preverify_bytes <= 8192)
  done;
  let last = tx ~message:(String.make 1024 'b') 100 in
  ignore (run last);
  expect "latest check reused" (!calls = 100);
  ignore (run (tx ~message:(String.make 1024 'b') 1));
  expect "evicted check recomputed" (!calls = 101);
  let item = tx ~message:(String.make 16384 'c') 101 in
  let result = run item in
  expect "large check returned" (Octra_core.Preverify_worker.txs result = [item]);
  expect "large check not retained" ((C.stats cache).preverify_bytes <= 8192)

let test_check_root () =
  let cache = small_cache ~check_limit:8192 in
  let old = Weak.create 1 in
  let add_old () =
    let item = tx ~message:(String.make 1024 'd') 102 in
    Weak.set old 0 (Some item);
    run_preverify cache ~state_root:"old" [item]
      (fun items -> Lwt.return (ready_batch items)) |> Lwt_main.run |> ignore
  in
  add_old ();
  Gc.full_major ();
  expect "current result owned" (Weak.check old 0);
  run_preverify cache ~state_root:"new" []
    (fun items -> Lwt.return (ready_batch items)) |> Lwt_main.run |> ignore;
  Gc.full_major ();
  expect "old result released" (not (Weak.check old 0));
  expect "old bytes released" ((C.stats cache).preverify_bytes = 0);
  expect "old queue released" ((C.stats cache).preverify_queue = 0)

let test_check_late () =
  let cache = small_cache ~check_limit:8192 in
  let item = tx 103 in
  let second = tx 104 in
  let job, resolve = Lwt.wait () in
  let old = run_preverify cache ~state_root:"old" [item; second]
    (function
      | [entry] when entry = item -> job
      | items -> Lwt.return (ready_batch items)) in
  run_preverify cache ~state_root:"new" [item]
    (fun items -> Lwt.return (ready_batch items)) |> Lwt_main.run |> ignore;
  let before = C.stats cache in
  Lwt.wakeup_later resolve (ready_batch [item]);
  let result = Lwt_main.run old in
  expect "old waiter completed" (Octra_core.Preverify_worker.txs result = [item; second]);
  expect "late result did not reenter" ((C.stats cache).preverify_size = 1);
  expect "late result accounting" ((C.stats cache).preverify_bytes = before.preverify_bytes)

let test_check_pending () =
  let cache = small_cache ~check_limit:1024 in
  let item = tx 105 in
  let job, resolve = Lwt.task () in
  let calls = ref 0 in
  let verify _ = incr calls; job in
  let first = run_preverify cache ~state_root:"root" [item] verify in
  run_preverify cache ~state_root:"root" [tx ~message:(String.make 2048 'e') 106]
    (fun items -> Lwt.return (ready_batch items)) |> Lwt_main.run |> ignore;
  let second = run_preverify cache ~state_root:"root" [item] verify in
  Lwt.cancel first;
  expect "shared task not cancelled" (Lwt.is_sleeping job);
  expect "pending not duplicated" (!calls = 1);
  Lwt.wakeup_later resolve (ready_batch [item]);
  let result = Lwt_main.run second in
  expect "pending returned" (Octra_core.Preverify_worker.txs result = [item]);
  expect "pending completion budget" ((C.stats cache).preverify_bytes <= 1024)

let test_check_aba () =
  List.iter (fun outcome ->
    let cache = small_cache ~check_limit:8192 in
    let item = tx 107 in
    let job, resolve = Lwt.task () in
    let old = run_preverify cache ~state_root:"a" [item] (fun _ -> job) in
    let observed = Lwt.catch
      (fun () -> Lwt.map (fun _ -> ()) old)
      (fun _ -> Lwt.return_unit) in
    run_preverify cache ~state_root:"b" []
      (fun items -> Lwt.return (ready_batch items)) |> Lwt_main.run |> ignore;
    let calls = ref 0 in
    let verify items = incr calls; Lwt.return (ready_batch items) in
    run_preverify cache ~state_root:"a" [item] verify |> Lwt_main.run |> ignore;
    let before = C.stats cache in
    begin match outcome with
    | `Failure -> Lwt.wakeup_later_exn resolve (Failure "expected failure")
    | `Deferred ->
      Lwt.wakeup_later resolve Octra_core.Preverify_worker.{
        ready = [];
        skipped = [{ tx = item; reason = "pending"; kind = Deferred }];
      }
    | `Ready -> Lwt.wakeup_later resolve (ready_batch [item])
    end;
    Lwt_main.run observed;
    expect "aba retained count" ((C.stats cache).preverify_size = before.preverify_size);
    expect "aba retained bytes" ((C.stats cache).preverify_bytes = before.preverify_bytes);
    run_preverify cache ~state_root:"a" [item] verify |> Lwt_main.run |> ignore;
    expect "aba retained result" (!calls = 1)) [`Failure; `Deferred; `Ready]

let test_bundle_wait () =
  let cache = C.create ~cap:2 in
  let runtime = C.node_runtime cache in
  let pending = runtime.wait_bundle (empty_header 1L) in
  expect "wait initially pending" (Lwt.is_sleeping pending);
  runtime.store_empty_bundle (empty_header 2L);
  Lwt_main.run (Lwt.pause ());
  expect "other proposal stays pending" (Lwt.is_sleeping pending);
  runtime.store_empty_bundle (empty_header 1L);
  Lwt_main.run pending;
  Lwt_main.run (runtime.wait_bundle (empty_header 1L));
  ignore (C.store cache ~pid:(C_hash.proposal_id (empty_header 3L)) ~tx_hashes:["missing"] ~txs:[] ~receipts_json:[]);
  let invalid = runtime.wait_bundle (empty_header 3L) in
  expect "invalid data stays pending" (Lwt.is_sleeping invalid);
  runtime.store_empty_bundle (empty_header 2L);
  Lwt_main.run (Lwt.pause ());
  expect "other data cannot validate entry" (Lwt.is_sleeping invalid);
  runtime.store_empty_bundle (empty_header 3L);
  Lwt_main.run invalid;
  let cancelled = runtime.wait_bundle (empty_header 4L) in
  Lwt.cancel cancelled;
  runtime.store_empty_bundle (empty_header 4L);
  expect "cancelled wait is not revived"
    (match Lwt.state cancelled with Lwt.Fail Lwt.Canceled -> true | _ -> false)

let test_bundle_join () =
  let module F = Octra_node_runtime.Consensus_bundle_fetch in
  let cache = C.create ~cap:2 in
  let runtime = C.node_runtime cache in
  let query, _ = Lwt.task () in
  let pending = F.join ~ready:(runtime.wait_bundle (empty_header 1L)) query in
  expect "join waits without data" (Lwt.is_sleeping pending);
  runtime.store_empty_bundle (empty_header 1L);
  expect "local result wins" (Lwt_main.run pending = None);
  expect "unused network job is cancelled"
    (match Lwt.state query with Lwt.Fail Lwt.Canceled -> true | _ -> false);
  let ready = runtime.wait_bundle (empty_header 2L) in
  let query, resolve = Lwt.task () in
  let pending = F.join ~ready query in
  Lwt.wakeup_later resolve (Some "peer");
  expect "peer result wins" (Lwt_main.run pending = Some "peer");
  expect "unused waiter is cancelled"
    (match Lwt.state ready with Lwt.Fail Lwt.Canceled -> true | _ -> false)

let test_finalized_wake () =
  let module F = Octra_node_runtime.Consensus_bundle_fetch in
  let cache = C.create ~cap:2 in
  let runtime = C.node_runtime cache in
  let query, _ = Lwt.task () in
  let deps = F.{
    cached_bundle = (fun () -> Option.is_some (runtime.cached_bundle (empty_header 1L)));
    header_has_empty_bundle = (fun () -> false);
    store_empty_bundle = (fun () -> failwith "unexpected empty bundle");
    validate_bundle = (fun _ -> None);
    query_bundle = (fun ~validate:_ ->
      F.join ~ready:(runtime.wait_bundle (empty_header 1L)) query);
    store_accepted_bundle = (fun _ -> failwith "unexpected peer bundle");
  } in
  let pending = F.ensure_finalized deps ~epoch_id:1L in
  expect "finalized waits for bundle" (Lwt.is_sleeping pending);
  runtime.store_empty_proposal ~proposal_id:"other";
  Lwt_main.run (Lwt.pause ());
  expect "finalized ignores other proposal" (Lwt.is_sleeping pending);
  runtime.store_empty_bundle (empty_header 1L);
  expect "finalized uses local bundle"
    (Lwt_main.run pending = F.Finalized_ready);
  expect "finalized cancels network job"
    (match Lwt.state query with Lwt.Fail Lwt.Canceled -> true | _ -> false)

let test_bundle_cancel () =
  let module F = Octra_node_runtime.Consensus_bundle_fetch in
  let cache = C.create ~cap:2 in
  let runtime = C.node_runtime cache in
  let ready = runtime.wait_bundle (empty_header 1L) in
  let query, _ = Lwt.task () in
  let pending = F.join ~ready query in
  Lwt.cancel pending;
  expect "cancel releases network job"
    (match Lwt.state query with Lwt.Fail Lwt.Canceled -> true | _ -> false);
  expect "cancel releases cache waiter"
    (match Lwt.state ready with Lwt.Fail Lwt.Canceled -> true | _ -> false);
  let ready = runtime.wait_bundle (empty_header 2L) in
  let result = F.join ~ready (Lwt.fail (Failure "query failed")) in
  expect "query failure is retained"
    (match Lwt.state result with Lwt.Fail (Failure reason) -> reason = "query failed" | _ -> false);
  expect "failed query releases waiter"
    (match Lwt.state ready with Lwt.Fail Lwt.Canceled -> true | _ -> false)

let read_wallet_member chain domain json =
  let module T = Transaction in
  let module S = Octra_core.Tx_signature in
  let module B = Octra_node_runtime.Consensus_bundle_validation in
  let module Codec = Octra_consensus.C_codec in
  let module E = Mirage_crypto_ec.Ed25519 in
  let get = function Ok value -> value | Error why -> fail why in
  let scope = S.for_domain ~chain_id:chain ~domain in
  let tx = get (S.read_order scope json) in
  let request = T.Budgeted tx in
  let id = T.request_id request in
  let raw = Digestif.SHA256.(to_raw_string (of_hex id)) in
  let head = {(header 11L) with chain_id = chain; tx_list_hash = C_engine.tx_list_hash_for_header [raw]} in
  let key = E.priv_of_octets (String.make 32 'q') |> Result.get_ok in
  let public = E.(pub_of_priv key |> pub_to_octets) in
  let responder_addr = Octra_core.Crypto.Address.address_from_pubkey (Base64.encode_exn public) in
  let frame = Codec.{chain_id = chain; epoch_id = head.epoch_id; proposal_id = C_hash.proposal_id head;
    responder_addr; tx_hashes = [raw]; txs_json = [Yojson.Safe.to_string json]; receipts_json = []; signature = ""} in
  let signed = {frame with signature = E.sign ~key (C_hash.bundle_response_sign_bytes frame)} in
  let read = Codec.decode_bundle_response (Codec.encode_bundle_response signed) in
  expect "peer signature differs" (read.proposal_id = C_hash.proposal_id head && C_hash.verify_ed25519 ~pubkey_raw:public
    ~msg:(C_hash.bundle_response_sign_bytes read) ~signature:read.signature);
  let ids = List.map (fun bits -> Digestif.SHA256.(to_hex (of_raw_string bits))) read.tx_hashes in
  match get (B.members ~hashes:ids read.txs_json) with
  | [T.Budgeted received] when received = tx && get (S.read_order scope (T.request_wire (T.Budgeted received))) = tx -> id
  | _ -> fail "wallet order changed across signed bundle"

let test_ready_parent () =
  let module K = Octra_core in
  let module S = K.Store_irmin in
  let run = Lwt_main.run in
  Test_workspace.with_dir "ready_parent" (fun dir ->
    let store = run (S.open_store (Filename.concat dir "store")) in
    Fun.protect ~finally:(fun () -> run (S.close store)) (fun () ->
      run (S.set_meta store "height" "1");
      let book = K.Ledger.load store and root = run (S.state_hash store) in
      let ready = List.init 6 (fun n -> tx ~op_type:Transaction.ValidatorReady n) in
      let inspect root txs check = run (K.State_preview.for_checks ~base_store:store ~base_ledger:book
        ~epoch_id:2 ~root txs check) in
      let never _ = fail "unverified parent reached worker" in
      expect "Ready copied the account table" (inspect root ready (fun scoped ->
        Lwt.return_ok (Option.is_none scoped)) = Ok true);
      let batch ledger = K.Preverify_worker.run_many ~registered:false ~keyed:false ~strict:true
        ~field_policy:K.Private_ledger.Unique_fields ?ledger ready |> Lwt.map Result.ok in
      let prior = run (K.State_preview.with_state ~base_store:store ~base_ledger:book ~epoch_id:2
        ~proposal_id:"ready" ~expected_prev_root:root (fun _ ledger -> batch (Some ledger))) in
      let checked = inspect root ready batch in
      expect "Ready receipts or order changed" (checked = prior && match checked with
        | Ok {ready = items; skipped = []} -> List.map (fun (i : K.Preverify_worker.ready) ->
          i.tx, i.receipt) items = List.map (fun tx -> tx, None) ready
        | _ -> false);
      List.iter (fun op_type ->
        let inputs = ready @ [tx ~op_type 6] in
        expect "proof did not use a detached ledger" (inspect root inputs (function
          | Some scoped when scoped != book -> Lwt.return_error "proof refused"
          | _ -> Lwt.return_ok ()) = Error "proof refused"))
        Transaction.[EncryptOp; KeySwitch; CircleCall];
      expect "incorrect Ready parent" (inspect (String.make 64 '0') ready never = Error "preview_state_changed");
      book.dirty <- true;
      expect "dirty Ready parent" (inspect root ready never = Error "ledger clone requires flushed accounts");
      book.dirty <- false;
      ignore (Result.get_ok (K.Ledger.begin_journal book));
      expect "Ready during a journal" (inspect root ready never = Error "ledger clone requires no active journal");
      ignore (Result.get_ok (K.Ledger.abort_journal book));
      expect "head changed while checking Ready" (inspect root ready (fun _ ->
        Lwt.map Result.ok (S.set_meta store "height" "2")) = Error "preview_state_changed")))

let suite () =
  test_ready_parent ();
  test_check_owner ();
  test_bundle_wait ();
  test_bundle_join ();
  test_finalized_wake ();
  test_bundle_cancel ();
  test_text_sharing ();
  test_cache_bytes ();
  test_check_bytes ();
  test_check_root ();
  test_check_late ();
  test_check_pending ();
  test_check_aba ();
  test_store_cached_and_stats ();
  test_peek_does_not_count ();
  test_lookup_counts_and_evicts ();
  test_shared_count ();
  test_shared_txs_byte_limit ();
  test_decode_and_parse_txs ();
  test_fee_members ();
  test_nonfinite_time ();
  test_bundle_retry ();
  test_oversized_bundle_rejected ();
  test_summary_tick ();
  test_log_empty ();
  test_node_runtime ();
  test_body_memo ();
  test_finalized_check ();
  test_frozen_prune ();
  test_check_reuse ();
  test_check_cancel ();
  test_check_retry ();
  test_check_defer ();
  test_check_roles ();
  test_check_epoch ();
  test_circle_isolation ();
  test_check_hash ();
  print_endline "status = pass test = bundle_cache"

let () = match Array.to_list Sys.argv with
  | [_] -> suite ()
  | [_; "--order-id"; chain; domain] -> print_endline (read_wallet_member chain domain (Yojson.Safe.from_channel stdin))
  | _ -> fail "expected a signed order or no arguments"