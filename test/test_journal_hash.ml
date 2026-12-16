(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Journal = Octra_node_runtime.Consensus_finality_journal
module Cache = Octra_node_runtime.Consensus_bundle_cache
module Types = Octra_consensus.C_types
module Codec = Octra_consensus.C_codec
module Hash = Octra_consensus.C_hash
module Tx = Octra_core.Transaction
module Need = Octra_node_runtime.Sync_need
module Mark = Octra_node_runtime.Sync_mark
module Log = Octra_consensus.Finality_log

let expect name value = if not value then failwith name

let read_file path =
  let channel = open_in_bin path in
  Fun.protect ~finally:(fun () -> close_in channel) (fun () ->
    let size = in_channel_length channel in
    if size > 16 * 1024 * 1024 then failwith "record size";
    really_input_string channel size)

let write_file path raw =
  let channel = open_out_bin path in
  Fun.protect ~finally:(fun () -> close_out channel) (fun () ->
    output_string channel raw)

let check_cache bundle =
  let cache = Cache.create ~cap:1 in
  ignore ((Cache.node_runtime cache).restore_members ~proposal_id:"journal"
    ~tx_hashes:bundle.Journal.tx_hashes ~txs:bundle.txs
    ~receipts_json:bundle.receipts_json);
  match Cache.cached cache "journal" with
  | Cache.Cached decoded ->
    expect "recovered transaction hashes"
      (decoded.tx_hashes = List.map Tx.request_id bundle.txs)
  | Cache.Missing -> failwith "recovered bundle missing"
  | Cache.Decode_error reason -> failwith reason

let check_record base chain validator_set =
  match Journal.read_validated ~chain_id:chain ~validator_set base with
  | Journal.Valid { bundle = Some bundle; _ } -> check_cache bundle
  | Journal.Invalid reason -> failwith reason
  | _ -> failwith "record unavailable"

let check_refetch ?(via_range = false) base validator_set (cert : Types.finalize) bundle =
  let module Apply = Octra_node_runtime.Consensus_finalized_apply in
  let stored = ref None in
  let queries = ref 0 in
  let released = ref false in
  let response = Octra_consensus.C_driver.{responder_addr = "test";
    tx_hashes = List.map Octra_node_runtime.Text.hash32_hex bundle.Journal.tx_hashes;
    txs_json = List.map Tx.request_bytes bundle.txs;
    receipts_json = bundle.receipts_json} in
  let deps = Apply.{
    finish_applied = (fun _ -> false);
    check_finality = (fun value -> Log.check_write base (Log.of_finalize value));
    write_finality = (fun value -> Log.write base (Log.of_finalize value));
    persist_finality_certificate = (fun ~validator_set value ->
      Journal.prepare base ~chain_id:cert.chain_id ~validator_set value);
    store_proposer = ignore;
    persist_finality_bundle = Journal.persist_bundle base;
    chaos_after_finality_log = (fun () -> ());
    cached_bundle_data = (fun _ -> !stored);
    checked_bundle_data = (fun ~rules:_ _ -> None);
    check_bundle = Octra_node_runtime.Consensus_finality_journal.validate_bundle;
    header_has_empty_bundle = (fun _ -> false);
    store_empty_bundle = (fun _ -> failwith "unexpected empty bundle");
    query_bundle = (fun header ~validate ->
      incr queries;
      expect "query targets certificate"
        (header = cert.header && Hash.proposal_id header = cert.proposal_id);
      expect "bad peer bundle refused"
        (not (validate {response with tx_hashes = []}));
      expect "peer bundle accepted" (validate response);
      Lwt.return (if via_range then None else Some response));
    store_accepted_bundle = (fun ~proposal_id:_ accepted ->
      let decoded = accepted.Octra_node_runtime.Consensus_bundle_fetch.bundle in
      stored := Some (decoded.tx_hashes, decoded.txs, decoded.receipts_json));
    sleep = (fun _ -> failwith "unexpected bundle wait");
    range_bundle = (fun header ~timeout ->
      expect "range within remaining budget" (timeout > 0. && timeout <= 1.);
      expect "range requested after bundle miss" (via_range && !queries = 1);
      let record = Octra_consensus.C_codec.{
        epoch_id = cert.epoch_id; prev_state_root = header.prev_state_root;
        state_root = header.proposed_state_root; tx_list_hash = header.tx_list_hash;
        tx_hashes = response.tx_hashes; txs_json = response.txs_json;
        receipt_root = header.receipt_root; receipts_json = response.receipts_json;
        epoch_ts = header.ts; creator_addr = header.creator_addr;
        commit_round = cert.commit_round; reward_source = None; finality = None;
      } in
      let reply = Octra_consensus.C_driver.{
        responder_addr = "range"; request_id = "range"; status = "ok";
        records = [record]; next_epoch = None;
      } in
      expect "range wrong epoch accepted"
        (Apply.range_payload ~header { reply with records = [{record with epoch_id = 0L}] } = None);
      expect "range wrong payload accepted"
        (Apply.range_payload ~header { reply with records = [{record with txs_json = []}] } = None);
      Lwt.return (Apply.range_payload ~header reply));
    bundle_wait_timeout_seconds = 1.;
    bundle_wait_expired = (fun ~epoch_id:_ -> failwith "unexpected expiry");
    post_finalize = (fun ~epoch_id ~proposed_root ->
      expect "release checks committed inputs"
        (epoch_id = cert.epoch_id && proposed_root = cert.header.proposed_state_root);
      check_record base cert.chain_id validator_set;
      released := true;
      Lwt.return Octra_node_runtime.Consensus_post_finalize.Applied)} in
  ignore (Lwt_main.run (Apply.run deps ~validator_set cert));
  expect "refetch releases only durable bundle" (!released && !queries = 1)

let check_bundle_deadline ?(done_early = false) validator_set (cert : Types.finalize) =
  let module Apply = Octra_node_runtime.Consensus_finalized_apply in
  let queries = ref 0 in
  let expired = ref 0 in
  let finished = ref false and canceled = ref false in
  let deps = Apply.{
    finish_applied = (fun _ -> !finished);
    check_finality = ignore;
    write_finality = ignore;
    persist_finality_certificate = (fun ~validator_set:_ value -> value);
    store_proposer = ignore;
    persist_finality_bundle = (fun _ _ -> ());
    chaos_after_finality_log = (fun () -> ());
    cached_bundle_data = (fun _ -> None);
    checked_bundle_data = (fun ~rules:_ _ -> None);
    check_bundle = Octra_node_runtime.Consensus_finality_journal.validate_bundle;
    header_has_empty_bundle = (fun _ -> false);
    store_empty_bundle = (fun _ -> failwith "unexpected empty bundle");
    query_bundle = (fun _ ~validate:_ ->
      incr queries;
      finished := done_early;
      let open Lwt.Syntax in
      let wait = Lwt_unix.sleep 0.02 in
      Lwt.on_cancel wait (fun () -> canceled := true);
      let* () = wait in
      Lwt.return_none);
    store_accepted_bundle = (fun ~proposal_id:_ _ ->
      failwith "unexpected bundle");
    sleep = Lwt_unix.sleep;
    range_bundle = (fun _ ~timeout:_ -> Lwt.return_none);
    bundle_wait_timeout_seconds = 0.01;
    bundle_wait_expired = (fun ~epoch_id:_ -> incr expired);
    post_finalize = (fun ~epoch_id:_ ~proposed_root:_ ->
      failwith "unexpected apply");
  } in
  let result = Lwt_main.run (Apply.run deps ~validator_set cert) in
  if done_early then begin
    expect "completed epoch kept fetching" (!queries = 1 && !canceled);
    expect "completed epoch was not acknowledged"
      (result = Octra_node_runtime.Consensus_post_finalize.Applied && !expired = 0)
  end else begin
  expect "bundle deadline did not defer"
    (match result with Octra_node_runtime.Consensus_post_finalize.Deferred _ -> true
      | _ -> false);
  expect "bundle deadline restarted a slow request" (!queries = 1);
  expect "bundle deadline was not recorded" (!expired = 1)
  end

let check_set_drop validator_set (cert : Types.finalize) bundle =
  let base = Test_workspace.unique_dir "journal-set" in
  let head = Int64.to_int cert.epoch_id - 1 in
  Journal.persist_certificate base ~validator_set cert;
  Journal.persist_bundle base cert bundle;
  Log.write base (Log.of_finalize cert);
  let file = Filename.concat base "finality/pending_finalized.json" in
  let before = read_file file in
  let entries = Log.read base in
  let other = Types.make_validator_set (List.tl validator_set.Types.validators) in
  expect "different set refuses journal"
    (match Journal.read_validated ~chain_id:cert.chain_id ~validator_set:other base with
     | Journal.Invalid _ -> true | _ -> false);
  expect "certified journal cannot be discarded"
    (Result.is_error (Journal.drop_invalid_unapplied base ~head));
  expect "set mismatch keeps journal bytes" (read_file file = before);
  expect "set mismatch keeps finality" (Log.read base = entries);
  let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string before) in
  let changed = `Assoc (("bundle", `Assoc [
    "tx_hashes", `List [];
    "txs", `List [];
    "receipts_json", `List [];
  ]) :: List.remove_assoc "bundle" fields) in
  let broken = Yojson.Safe.to_string changed in
  write_file file broken;
  expect "different bundle refuses journal"
    (match Journal.read_validated ~chain_id:cert.chain_id ~validator_set base with
     | Journal.Invalid _ -> true | _ -> false);
  expect "selected set still checks bundle"
    (match Journal.read_selected ~chain_id:cert.chain_id
      ~expected_set:(fun _ -> Ok validator_set) base with
     | Error (Journal.Read_bundle _) -> true | _ -> false);
  expect "bad bundle cannot discard certificate"
    (Result.is_error (Journal.drop_invalid_unapplied base ~head));
  expect "bad bundle keeps journal bytes" (read_file file = broken);
  expect "bad bundle keeps finality" (Log.read base = entries);
  List.iter (fun repair ->
    expect "repair requires next epoch and parent root"
      (Result.is_error (Journal.read_selected ~repair ~chain_id:cert.chain_id
        ~expected_set:(fun _ -> Ok validator_set) base));
    expect "invalid repair leaves bytes" (read_file file = broken))
    [head - 1, cert.header.prev_state_root; head + 1, cert.header.prev_state_root;
      head, String.make 32 '\000'];
  expect "unknown set cannot repair"
    (Result.is_error (Journal.read_selected ~repair:(head, cert.header.prev_state_root)
      ~chain_id:cert.chain_id ~expected_set:(fun _ -> Ok other) base));
  expect "unknown set retains bundle" (read_file file = broken);
  expect "next certificate repaired without bundle"
    (match Journal.read_selected ~repair:(head, cert.header.prev_state_root)
      ~chain_id:cert.chain_id ~expected_set:(fun _ -> Ok validator_set) base with
     | Ok (Journal.Valid record) -> record.finalize = cert && record.bundle = None
     | _ -> false);
  expect "repair preserves finality" (Log.read base = entries);
  expect "restart keeps certificate"
    (match Journal.read_selected ~chain_id:cert.chain_id
      ~expected_set:(fun _ -> Ok validator_set) base with
     | Ok (Journal.Valid record) -> record.finalize = cert && record.bundle = None
     | _ -> false);
  check_refetch base validator_set cert bundle;
  check_record base cert.chain_id validator_set

let check_bad_drop validator_set (cert : Types.finalize) =
  let bad = {cert with precommits = List.map (fun (vote : Types.vote) ->
    {vote with signature = String.make 64 '\000'}) cert.precommits} in
  let head = Int64.to_int cert.epoch_id - 1 in
  let base = Test_workspace.unique_dir "journal-bad" in
  Journal.persist_certificate base ~validator_set bad;
  Log.write base (Log.of_finalize bad);
  expect "bad signature refuses journal"
    (match Journal.read_validated ~chain_id:cert.chain_id ~validator_set base with
     | Journal.Invalid _ -> true | _ -> false);
  expect "selected set still checks signatures"
    (match Journal.read_selected ~chain_id:cert.chain_id
      ~expected_set:(fun _ -> Ok validator_set) base with
     | Ok (Journal.Invalid _) -> true | _ -> false);
  let file = Filename.concat base "finality/pending_finalized.json" in
  let before = read_file file in
  let entries = Log.read base in
  expect "wrong head refuses removal"
    (Result.is_error (Journal.drop_invalid_unapplied base ~head:(head - 1)));
  expect "wrong head keeps journal" (read_file file = before);
  expect "wrong head keeps finality" (Log.read base = entries);
  expect "invalid certificate removed"
    (Journal.drop_invalid_unapplied base ~head = Ok 1);
  expect "invalid pending removed" (not (Journal.pending base));
  expect "invalid finality removed" (Log.read base = []);
  let base = Test_workspace.unique_dir "journal-other-log" in
  Journal.persist_certificate base ~validator_set bad;
  Log.write base (Log.of_finalize cert);
  let file = Filename.concat base "finality/pending_finalized.json" in
  let before = read_file file in
  let entries = Log.read base in
  expect "different certificate refuses removal"
    (Result.is_error (Journal.drop_invalid_unapplied base ~head));
  expect "different certificate keeps journal" (read_file file = before);
  expect "different certificate keeps finality" (Log.read base = entries)

let check_finish base validator_set (cert : Types.finalize) =
  let chain = cert.chain_id in
  let head = Int64.to_int cert.epoch_id in
  let root = cert.header.proposed_state_root in
  let need = Need.journal ~epoch:head ~head:(head - 1) in
  let entry = Log.of_finalize cert in
  let finish root =
    let checked =
      Journal.attested_root ~chain_id:chain ~validator_set ~head ~root ~entry base
    in
    Result.bind checked (fun _ ->
      Mark.consume_journal ~data_dir:base ~chain ~verified_head:head need)
  in
  expect "recovery marker stored"
    (Mark.write ~data_dir:base ~chain need = Ok Mark.Stored);
  expect "pending journal cannot finish" (Result.is_error (finish root));
  expect "pending marker preserved"
    (Mark.read ~data_dir:base ~chain = Mark.Ready need);
  Journal.promote_applied base ~epoch:cert.epoch_id ~state_root:root;
  Log.write base entry;
  expect "different root cannot finish"
    (Result.is_error (finish (String.make 32 '\000')));
  expect "root refusal preserves marker"
    (Mark.read ~data_dir:base ~chain = Mark.Ready need);
  expect "verified recovery finishes" (finish root = Ok ());
  expect "restart has no recovery plan"
    (Mark.need (Mark.read ~data_dir:base ~chain) = Ok None);
  expect "restart verifies committed head" (finish root = Ok ())

let check_conflict validator_set (cert : Types.finalize) changed =
  let base = Test_workspace.unique_dir "journal-conflict" in
  Journal.persist_certificate base ~validator_set cert;
  expect "first certificate verifies"
    (match Journal.read_validated ~chain_id:cert.chain_id ~validator_set base with
     | Journal.Valid _ -> true | _ -> false);
  let second = Test_workspace.unique_dir "journal-second" in
  Journal.persist_certificate second ~validator_set changed;
  expect "second certificate verifies"
    (match Journal.read_validated ~chain_id:cert.chain_id ~validator_set second with
     | Journal.Valid _ -> true | _ -> false);
  let pending = Filename.concat base "finality/pending_finalized.json" in
  let before = read_file pending in
  let refused =
    try Journal.persist_certificate base ~validator_set changed; false
    with Failure reason -> reason = "conflicting finality journal certificate"
  in
  expect "conflict refused" refused;
  expect "prior journal unchanged" (read_file pending = before);
  let need = Need.conflict ~epoch:12 ~head:11 in
  expect "conflict marker retained"
    (Mark.read ~data_dir:base ~chain:cert.chain_id = Mark.Ready need);
  let file = Filename.concat base "finality/conflict.json" in
  let evidence = read_file file in
  let open Yojson.Safe.Util in
  let decoded = Yojson.Safe.from_string evidence in
  let encoded value = Codec.encode_finalize value |> Base64.encode_exn in
  expect "incoming certificate retained"
    (decoded |> member "incoming" |> to_string = encoded changed);
  expect "prior certificate retained"
    (decoded |> member "pending" |> member "finalize" |> to_string
     = encoded cert);
  (try Journal.persist_certificate base ~validator_set changed with Failure _ -> ());
  expect "first evidence is immutable" (read_file file = evidence);
  expect "local attestation cannot consume conflict"
    (Result.is_error
       (Mark.consume_journal ~data_dir:base ~chain:cert.chain_id ~verified_head:20 need));
  let base = Test_workspace.unique_dir "journal-log" in
  expect "log conflict is recorded"
    (try
       Journal.guard base changed (fun () ->
         failwith "conflicting finality at committed height")
     with Failure reason -> reason = "conflicting finality at committed height");
  expect "log conflict keeps certificate"
    (Sys.file_exists (Filename.concat base "finality/conflict.json"));
  let base = Test_workspace.unique_dir "journal-write" in
  Journal.persist_certificate base ~validator_set cert;
  Unix.mkdir (Filename.concat base "finality/conflict.json") 0o750;
  (try Journal.persist_certificate base ~validator_set changed with Failure _ -> ());
  expect "failed evidence write still holds"
    (Mark.read ~data_dir:base ~chain:cert.chain_id = Mark.Ready need)

let check_pending validator_set (cert : Types.finalize) next bundle =
  let base = Test_workspace.unique_dir "journal-pending" in
  Journal.persist_certificate base ~validator_set cert;
  Journal.persist_bundle base cert bundle;
  Log.write base (Log.of_finalize cert);
  let before = read_file (Filename.concat base "finality/pending_finalized.json") in
  let rejected =
    try Journal.persist_certificate base ~validator_set next; false
    with Failure reason -> Journal.classify_conflict (Failure reason) = None
  in
  expect "different height is pending work" rejected;
  expect "pending height does not mark conflict"
    (Mark.read ~data_dir:base ~chain:cert.chain_id = Mark.Missing);
  expect "pending record preserved"
    (read_file (Filename.concat base "finality/pending_finalized.json") = before);
  Journal.promote_applied base ~epoch:cert.epoch_id
    ~state_root:cert.header.proposed_state_root;
  Journal.persist_certificate base ~validator_set next;
  expect "next height starts after promotion"
    (Journal.read_pending_epoch base = Ok (Some next.epoch_id));
  expect "normal restart has no conflict evidence"
    (not (Sys.file_exists (Filename.concat base "finality/conflict.json")))

let check_quorum validator_set (cert : Types.finalize) later bundle =
  let first = { cert with precommits = List.tl cert.precommits } in
  let other = { cert with precommits = List.rev cert.precommits |> List.tl } in
  let base = Test_workspace.unique_dir "journal-quorum" in
  Journal.persist_certificate base ~validator_set first;
  Journal.persist_bundle base first bundle;
  check_record base cert.chain_id validator_set;
  Journal.promote base;
  Journal.persist_certificate base ~validator_set other;
  Journal.persist_bundle base other bundle;
  check_record base cert.chain_id validator_set;
  Journal.promote base;
  expect "equivalent quorum seed"
    (Journal.seed ~chain_id:cert.chain_id ~validator_set ~finalize:first base
     = Ok Journal.Seed_current);
  expect "equivalent quorum has no marker"
    (Mark.read ~data_dir:base ~chain:cert.chain_id = Mark.Missing);
  let base = Test_workspace.unique_dir "journal-seeded" in
  expect "compact checkpoint seeded"
    (Journal.seed ~chain_id:cert.chain_id ~validator_set ~finalize:first base
     = Ok Journal.Seeded);
  Journal.persist_certificate base ~validator_set other;
  Journal.persist_bundle base other bundle;
  Journal.promote base;
  expect "full record completes compact checkpoint"
    (Mark.read ~data_dir:base ~chain:cert.chain_id = Mark.Missing);
  expect "later round seed proves same block"
    (Journal.seed ~chain_id:cert.chain_id ~validator_set ~finalize:later base
     = Ok Journal.Seed_current);
  Journal.persist_certificate base ~validator_set later;
  Journal.persist_bundle base later bundle;
  check_record base cert.chain_id validator_set;
  Journal.promote base;
  expect "later round has no conflict"
    (Mark.read ~data_dir:base ~chain:cert.chain_id = Mark.Missing)

let check_seed_faults validator_set (cert : Types.finalize) changed =
  let seed base finalize =
    Journal.seed ~chain_id:cert.chain_id ~validator_set ~finalize base in
  let base = Test_workspace.unique_dir "seed-pending" in
  Journal.persist_certificate base ~validator_set cert;
  expect "pending seed is not conflict" (seed base cert = Error Journal.Seed_pending);
  expect "pending seed has no marker"
    (Mark.read ~data_dir:base ~chain:cert.chain_id = Mark.Missing);
  let base = Test_workspace.unique_dir "seed-invalid" in
  Unix.mkdir (Filename.concat base "finality") 0o750;
  write_file (Filename.concat base "finality/committed_finalized.json") "invalid";
  expect "invalid seed has distinct fault"
    (match seed base cert with Error (Journal.Seed_invalid _) -> true | _ -> false);
  expect "invalid seed is not contradiction"
    (Mark.read ~data_dir:base ~chain:cert.chain_id = Mark.Missing);
  let base = Test_workspace.unique_path "seed-io" in
  expect "write failure has distinct fault"
    (match seed base cert with Error (Journal.Seed_io _) -> true | _ -> false);
  expect "write failure has no conflict marker"
    (Mark.read ~data_dir:base ~chain:cert.chain_id = Mark.Missing);
  let base = Test_workspace.unique_dir "seed-conflict" in
  expect "seed control passes" (seed base cert = Ok Journal.Seeded);
  expect "same height contradiction retained"
    (match seed base changed with Error (Journal.Seed_conflict _) -> true | _ -> false);
  expect "seed conflict marker saved"
    (match Mark.read ~data_dir:base ~chain:cert.chain_id with
     | Mark.Ready need -> need.cause = Need.Conflict | _ -> false)

let check_seed_log (cert : Types.finalize) =
  let module Sync = Octra_node_runtime.Sync_finality in
  let base = Test_workspace.unique_dir "seed-log" in
  let entry = Log.of_finalize cert in
  let prior = { entry with proposal_id = ""; creator_addr = "";
    txid_hi = -1L; qc_hash = None } in
  Log.write base prior;
  expect "legacy log accepts verified completion"
    (Sync.preflight_log base cert = Ok false);
  expect "legacy completion is not conflict"
    (Mark.read ~data_dir:base ~chain:cert.chain_id = Mark.Missing);
  Log.write base entry;
  expect "legacy log is completed" (Log.last_entry_fast base = Some entry);
  expect "completed log is current" (Sync.preflight_log base cert = Ok true);
  let base = Test_workspace.unique_dir "seed-log-root" in
  Log.write base { prior with state_root = "different" };
  expect "different legacy root remains conflict"
    (match Sync.preflight_log base cert with Error (Sync.Conflict _) -> true | _ -> false);
  expect "different root leaves marker"
    (match Mark.read ~data_dir:base ~chain:cert.chain_id with
     | Mark.Ready need -> need.cause = Need.Conflict | _ -> false)

let check_join_gate validator_set (cert : Types.finalize) bundle empty =
  let base = Test_workspace.unique_dir "join-gate" in
  let set_hash = Octra_consensus.C_config.validator_set_hash validator_set in
  let root = cert.header.proposed_state_root in
  let txid = cert.header.txid_hi in
  Journal.persist_certificate base ~validator_set cert;
  Journal.persist_bundle base cert bundle;
  List.iter (fun (chain, hash, head, state, txid) ->
    expect "inconsistent pending is refused"
      (try Journal.resume_join ~chain_id:chain ~set_hash:(fun _ -> Ok hash)
        ~head ~root:state ~txid base; false with Failure _ -> true);
    expect "refusal retains pending" (Journal.pending base);
    expect "refusal does not invent conflict"
      (Mark.read ~data_dir:base ~chain:cert.chain_id = Mark.Missing)
  ) [
    "other", set_hash, 12, root, txid;
    cert.chain_id, "other", 12, root, txid;
    cert.chain_id, set_hash, 12, String.make 32 'x', txid;
    cert.chain_id, set_hash, 12, root, Int64.succ txid;
    cert.chain_id, set_hash, 14, root, txid;
    cert.chain_id, set_hash, 11, root, txid;
  ];
  let resume base cert = Journal.resume_join ~chain_id:cert.Types.chain_id
    ~set_hash:(fun _ -> Ok set_hash) ~head:12
    ~root:cert.header.proposed_state_root ~txid:cert.header.txid_hi base in
  resume base cert;
  expect "verified head completes pending" (not (Journal.pending base));
  let base = Test_workspace.unique_dir "join-no-bundle" in
  Journal.persist_certificate base ~validator_set cert;
  expect "nonempty bundle is required"
    (try resume base cert; false with Failure _ -> true);
  expect "missing bundle remains pending" (Journal.pending base);
  let base = Test_workspace.unique_dir "join-empty" in
  Journal.persist_certificate base ~validator_set empty;
  resume base empty;
  expect "empty bundle is reconstructed" (not (Journal.pending base));
  List.iter (fun broken ->
    let base = Test_workspace.unique_dir "join-damaged" in
    Journal.persist_certificate base ~validator_set cert;
    Journal.persist_bundle base cert bundle;
    Log.write base (Log.of_finalize cert);
    let file = Filename.concat base "finality/pending_finalized.json" in
    let fields = Yojson.Safe.Util.to_assoc (Yojson.Safe.from_string (read_file file)) in
    let encoded = Yojson.Safe.to_string (`Assoc
      (("bundle", broken) :: List.remove_assoc "bundle" fields)) in
    write_file file encoded;
    let entries = Log.read base in
    let recover () = Journal.resume_join ~chain_id:cert.chain_id
      ~set_hash:(fun _ -> Ok set_hash) ~head:11
      ~root:cert.header.prev_state_root ~txid:0L base in
    recover ();
    expect "join retains verified certificate"
      (match Journal.read_validated ~chain_id:cert.chain_id ~validator_set base with
       | Journal.Valid record -> record.finalize = cert && record.bundle = None
       | _ -> false);
    expect "join repair keeps finality" (Log.read base = entries);
    let repaired = read_file file in
    recover ();
    expect "join repair repeats without mutation" (read_file file = repaired);
    check_refetch base validator_set cert bundle;
    resume base cert;
    expect "join repaired bundle completes" (not (Journal.pending base)))
    [`String "invalid"; `Assoc ["tx_hashes", `List []; "txs", `List [];
      "receipts_json", `List []]]

let check_rebind validator_set (cert : Types.finalize) (later : Types.finalize) bundle =
  let legacy = Types.make_validator_set
    (validator_set.Types.validators |> List.rev |> List.tl |> List.rev) in
  List.iter (fun original ->
    let base = Test_workspace.unique_dir "journal-rebind" in
    let entry = Log.of_finalize original in
    let current = Filename.concat base "finality/committed_finalized.json" in
    let history = Filename.concat base "finality/committed/12.json" in
    Journal.persist_certificate base ~validator_set:legacy original;
    Journal.persist_bundle base original bundle;
    Log.write base entry;
    Journal.promote base;
    let old = read_file history in
    let old_current = read_file current in
    let rebind () = Journal.rebind_committed ~chain_id:cert.chain_id
      ~validator_set ~entry base in
    expect "rebind succeeds" (rebind () = Ok Journal.Rewritten);
    let repaired = read_file current in
    write_file history old;
    expect "rebind retry finishes interrupted copy" (rebind () = Ok Journal.Unchanged);
    expect "history receives complete checked record"
      (match Journal.read_history_epoch_validated ~chain_id:cert.chain_id
        ~validator_set ~epoch:12L base with
       | Journal.Valid record -> Codec.encode_finalize record.finalize = Codec.encode_finalize original
       | _ -> false);
    write_file current old_current;
    expect "rebind finishes history-first copy" (rebind () = Ok Journal.Rewritten);
    write_file history old;
    expect "seed finishes interrupted copy"
      (Journal.seed ~chain_id:cert.chain_id ~validator_set ~finalize:original base
       = Ok Journal.Seeded);
    expect "repair leaves current proof unchanged" (read_file current = repaired);
    let invalid = { original with precommits = [] } in
    let json = Yojson.Safe.from_string old in
    let changed = match json with
      | `Assoc fields -> `Assoc (List.map (fun (name, value) ->
          name, if name = "finalize" then `String (Base64.encode_exn (Codec.encode_finalize invalid))
          else value) fields)
      | _ -> failwith "history record" in
    write_file history (Yojson.Safe.to_string changed);
    expect "invalid different certificate stays refused" (Result.is_error (rebind ()));
    expect "invalid history blocks seed"
      (match Journal.seed ~chain_id:cert.chain_id ~validator_set ~finalize:original base with
       | Error (Journal.Seed_invalid _) -> true | _ -> false);
    expect "refusal preserves current" (read_file current = repaired))
    [cert; { cert with precommits = List.rev cert.precommits |> List.tl }];
  let base = Test_workspace.unique_dir "journal-round-copy" in
  Journal.persist_certificate base ~validator_set:legacy
    { later with precommits = List.rev later.precommits |> List.tl };
  Journal.persist_bundle base later bundle;
  Journal.promote base;
  let donor = Test_workspace.unique_dir "journal-round-source" in
  Journal.persist_certificate donor ~validator_set:legacy
    { cert with precommits = List.rev cert.precommits |> List.tl };
  Journal.persist_bundle donor cert bundle;
  Journal.promote donor;
  write_file (Filename.concat base "finality/committed_finalized.json")
    (read_file (Filename.concat donor "finality/committed_finalized.json"));
  let selected = { cert with precommits = List.rev cert.precommits |> List.tl } in
  expect "history may carry another valid round"
    (Journal.rebind_committed ~chain_id:cert.chain_id ~validator_set
      ~entry:(Log.of_finalize selected) base = Ok Journal.Rewritten);
  expect "history round and set are replaced together"
    (match Journal.read_history_epoch_validated ~chain_id:cert.chain_id
      ~validator_set ~epoch:12L base with
     | Journal.Valid record -> record.finalize.commit_round = selected.commit_round
     | _ -> false);
  List.iter (fun repair ->
    let base = Test_workspace.unique_dir "journal-other-quorum" in
    let current = { cert with precommits = List.rev cert.precommits |> List.tl } in
    let other = { cert with precommits = List.filteri (fun i _ -> i <> 2) cert.precommits } in
    let donor = Test_workspace.unique_dir "journal-other-source" in
    Journal.persist_certificate donor ~validator_set:legacy other;
    Journal.persist_certificate base ~validator_set:legacy current;
    Journal.persist_bundle base current bundle;
    Log.write base (Log.of_finalize current);
    Journal.promote base;
    write_file (Filename.concat base "finality/committed/12.json")
      (read_file (Filename.concat donor "finality/pending_finalized.json"));
    let repaired = if repair then
      Journal.repair_committed ~chain_id:cert.chain_id ~validator_set
        ~entry:(Log.of_finalize current) ~finalize:cert base = Ok Journal.Proof_repaired
    else Journal.rebind_committed ~chain_id:cert.chain_id ~validator_set
      ~entry:(Log.of_finalize current) base = Ok Journal.Rewritten in
    expect "different checked quorum permits repair" repaired;
    expect "other quorum repair completes history"
      (match Journal.read_history_epoch_validated ~chain_id:cert.chain_id
        ~validator_set ~epoch:12L base with
       | Journal.Valid _ -> true | _ -> false)) [false; true]

let check_stage_order validator_set (cert : Types.finalize) changed bundle =
  let base = Test_workspace.unique_dir "stage-order" in
  Log.write base (Log.of_finalize cert);
  expect "log disagreement refuses staging"
    (try ignore (Journal.stage base ~chain_id:cert.chain_id ~validator_set ~bundle changed);
      false with Failure _ -> true);
  expect "refused input never becomes pending" (not (Journal.pending base));
  let evidence = read_file (Filename.concat base "finality/conflict.json")
    |> Yojson.Safe.from_string in
  expect "evidence preserves absent prior pending"
    (Yojson.Safe.Util.member "pending" evidence = `Null);
  let base = Test_workspace.unique_dir "stage-invalid" in
  let invalid = { cert with precommits = [] } in
  expect "invalid input cannot stage"
    (try ignore (Journal.prepare base ~chain_id:cert.chain_id ~validator_set invalid);
      false with Failure _ -> true);
  expect "invalid input leaves no pending or conflict"
    (not (Journal.pending base)
     && Mark.read ~data_dir:base ~chain:cert.chain_id = Mark.Missing)

let check_live_round ?(reverse = false) ?(worker = false)
    validator_set (cert : Types.finalize) later next bundle =
  let module R = Octra_node_runtime.Consensus_finality_runtime in
  let module S = Octra_node_runtime.Consensus_finalized_shell in
  let module State = Octra_node_runtime.Consensus_finality_state in
  let base = Test_workspace.unique_dir "live-round" in
  Journal.persist_certificate base ~validator_set cert;
  Journal.persist_bundle base cert bundle;
  Log.write base (Log.of_finalize cert);
  let state = State.create () in
  let finality = State.callbacks state in
  let epoch = Int64.to_int cert.epoch_id in
  let head = ref (epoch - 1) in
  let pause, resume = Lwt.wait () in
  let saved_root = ref (Some cert.header.proposed_state_root) in
  let cache = Cache.create ~cap:4 in
  ignore ((Cache.node_runtime cache).restore_members ~proposal_id:cert.proposal_id ~tx_hashes:(List.map Tx.request_id bundle.txs)
    ~txs:bundle.txs ~receipts_json:bundle.receipts_json);
  let node_deps = R.node_deps_of_runtime R.{
    committed_epoch_root_raw = (fun _ -> !saved_root);
    data_dir = base;
    bundles = Cache.node_runtime cache;
    driver_ref = ref None;
    proposal_state = Octra_node_runtime.Consensus_proposal_state.create ();
    catchup_queue = Octra_node_runtime.Consensus_catchup_queue.create ();
    consensus_finalized = ref false;
    current_epoch = ref epoch;
    committed_head_epoch = (fun () -> !head);
    sleep = (fun _ ->
      if worker then Lwt.fail (Octra_core.Private_ledger.Worker_stopped "permanent")
      else if !head < epoch then pause else Lwt.return_unit);
    read_pre_finalize_root = (fun () -> Some cert.header.prev_state_root);
    read_commit_root = (fun () -> Lwt.return (Some cert.header.proposed_state_root));
    read_local_root_raw = (fun () -> Lwt.return cert.header.proposed_state_root);
    apply_timeout_seconds = 1.;
    stall_timeout_seconds = 2.;
    require_sync = (fun _ -> failwith "unexpected live sync");
    fatal_exit = (fun () -> failwith "unexpected live exit");
    catchup_active = ref false;
    runtime_state = Octra_node_runtime.Consensus_runtime_state.create ();
    set_state_attested = (fun ~head:_ ~root:_ -> ());
    finality;
  } in
  let runtime = R.create_node node_deps in
  expect "pending certificate treated as committed" (not (node_deps.finish_applied cert));
  let deps = S.{
    prune_frozen = (fun ~finalized_epoch:_ -> ());
    store_expected_root = finality.store_expected_root;
    store_finalized = finality.store_finalized_with_set;
    remove_finalized = finality.remove_finalized;
    remove_proposer = finality.remove_proposer;
    committed_head_epoch = (fun () -> !head);
    driver = (fun () -> None);
    observer_mode = false;
    catchup_active = (fun () -> false);
    quarantine_active = (fun () -> false);
    state_attested = (fun () -> true);
    current_epoch = (fun () -> epoch);
    read_local_root_raw = (fun () -> Lwt.return cert.header.prev_state_root);
    queue_catchup_target = (fun ~target_epoch:_ ~reason:_ -> failwith "unexpected live queue");
    run_catchup_to_target = (fun _ ~target_epoch:_ ~reason:_ -> failwith "unexpected live catchup");
    mark_quarantine = (fun _ -> failwith "unexpected live quarantine");
    clear_quarantine = (fun _ -> ());
    apply_finalized = runtime.apply_finalized;
    replay_stashed_while_safe = runtime.replay_stashed_while_safe;
  } in
  let first = S.handle deps ~validator_set (if reverse then later else cert) in
  if worker then begin
    expect "finality lost worker stop"
      (try Lwt_main.run first; false
       with Octra_core.Private_ledger.Worker_stopped reason -> reason = "permanent");
    expect "worker stop changed committed head" (!head = epoch - 1);
    expect "worker stop removed certificate" (Journal.pending base)
  end else begin
  expect "live apply is pending" (Lwt.state first = Lwt.Sleep);
  let second = S.handle deps ~validator_set (if reverse then cert else later) in
  let round () = Option.map (fun value -> value.Octra_core.Epochlog.commit_round)
    (State.find_proposer state epoch) in
  expect "later notice keeps selected round" (round () = Some cert.commit_round);
  head := epoch;
  Lwt.wakeup resume ();
  Lwt_main.run (Lwt.join [first; second]);
  expect "committed certificate did not end wait" (node_deps.finish_applied cert);
  saved_root := Some "wrong root";
  expect "different applied root ended wait" (not (node_deps.finish_applied cert));
  saved_root := None;
  expect "missing applied root ended wait" (not (node_deps.finish_applied cert));
  saved_root := Some cert.header.proposed_state_root;
  head := epoch - 1;
  expect "certificate ahead of state ended wait" (not (node_deps.finish_applied cert));
  head := epoch;
  expect "different block ended wait" (not (node_deps.finish_applied
    {cert with header = {cert.header with proposed_state_root = String.make 32 'x'}}));
  let saved = match Journal.read_committed_epoch ~chain_id:cert.chain_id ~epoch:cert.epoch_id base with
    | Journal.Valid record -> record
    | _ -> failwith "live certificate missing" in
  let record = Codec.{
    epoch_id = cert.epoch_id;
    prev_state_root = cert.header.prev_state_root;
    state_root = cert.header.proposed_state_root;
    tx_list_hash = cert.header.tx_list_hash;
    tx_hashes = List.map Tx.request_id bundle.txs;
    txs_json = List.map Tx.request_bytes bundle.txs;
    receipts_json = bundle.receipts_json;
    receipt_root = cert.header.receipt_root;
    epoch_ts = cert.header.ts;
    creator_addr = cert.header.creator_addr;
    commit_round = Option.get (round ());
    reward_source = None;
    finality = Some { validator_set; finalize = saved.finalize };
  } in
  expect "live history round matches certificate"
    (Result.is_ok (Octra_consensus.C_catchup.verify_record_finality
      ~chain_id:cert.chain_id
      ~expected_validator_set_hash:(Octra_consensus.C_config.validator_set_hash validator_set)
      ~expected_txid:(Int64.succ cert.header.txid_hi) record));
  let module Apply = Octra_node_runtime.Consensus_finalized_apply in
  let module Fetch = Octra_node_runtime.Consensus_bundle_fetch in
  head := epoch - 1;
  let query, _ = Lwt.task () in
  let ready, _ = Lwt.task () in
  let node = node_deps in
  let apply = Apply.{
    check_finality = node.check_finality;
    finish_applied = node.finish_applied;
    write_finality = node.write_finality;
    persist_finality_certificate = node.persist_finality_certificate;
    persist_finality_bundle = node.persist_finality_bundle;
    store_proposer = ignore;
    chaos_after_finality_log = (fun () -> ());
    cached_bundle_data = (fun _ -> None);
    checked_bundle_data = (fun ~rules:_ _ -> None);
    check_bundle = Octra_node_runtime.Consensus_finality_journal.validate_bundle;
    header_has_empty_bundle = (fun _ -> false);
    store_empty_bundle = (fun _ -> failwith "unexpected empty data");
    query_bundle = (fun _ ~validate:_ -> Fetch.join ~ready query);
    store_accepted_bundle = (fun ~proposal_id:_ _ -> failwith "unexpected late data");
    sleep = Lwt_unix.sleep;
    range_bundle = (fun _ ~timeout:_ -> failwith "unexpected range");
    bundle_wait_timeout_seconds = 5.;
    bundle_wait_expired = (fun ~epoch_id:_ -> failwith "completed epoch expired");
    post_finalize = (fun ~epoch_id:_ ~proposed_root:_ -> failwith "repeated apply");
  } in
  let waiting = Apply.run apply ~validator_set cert in
  expect "journal wait did not start" (Lwt.is_sleeping waiting);
  Journal.persist_bundle base cert bundle;
  Journal.promote_applied base ~epoch:cert.epoch_id ~state_root:cert.header.proposed_state_root;
  head := epoch;
  Journal.persist_certificate base ~validator_set next;
  let path = Filename.concat base "finality/pending_finalized.json" in
  let bytes = read_file path in
  let result = Lwt_main.run (Lwt_unix.with_timeout 120. (fun () -> waiting)) in
  expect "next pending journal blocked completion"
    (result = Octra_node_runtime.Consensus_post_finalize.Applied);
  expect "completion changed next journal" (read_file path = bytes);
  expect "completion retained network query"
    (match Lwt.state query with Lwt.Fail Lwt.Canceled -> true | _ -> false);
  expect "completion retained cache waiter"
    (match Lwt.state ready with Lwt.Fail Lwt.Canceled -> true | _ -> false);
  expect "next pending journal rejected prior certificate" (node_deps.finish_applied cert);
  end

let check_apply_retry ?(foreign = false) ?(missing = false)
    validator_set (cert : Types.finalize) bundle =
  let module R = Octra_node_runtime.Consensus_finality_runtime in
  let module State = Octra_node_runtime.Consensus_finality_state in
  let module Checked = Octra_node_runtime.Consensus_epoch_apply_checked in
  let module Queue = Octra_node_runtime.Consensus_catchup_queue in
  let module Runtime = Octra_node_runtime.Consensus_runtime_state in
  let base = Test_workspace.unique_dir "apply-retry" in
  let finality = State.callbacks (State.create ()) in
  let epoch = Int64.to_int cert.epoch_id in
  finality.store_finalized_with_set ~epoch ~validator_set cert;
  let queue = Queue.create () in
  let state = Runtime.create () in
  let head = ref (epoch - 1) in
  let blocked = ref true in
  let applies = ref 0 and attested = ref 0 in
  let cache = Cache.create ~cap:4 in
  let store_bundle () =
    ignore ((Cache.node_runtime cache).restore_members ~proposal_id:cert.proposal_id ~tx_hashes:(List.map Tx.request_id bundle.Journal.txs)
      ~txs:bundle.txs ~receipts_json:bundle.receipts_json) in
  if not missing then store_bundle ();
  let tick () =
    if missing && !blocked then Lwt.return_unit
    else Checked.run Checked.{
      head = (fun () -> !head);
      set_current_epoch = ignore;
      catchup_active = (fun () -> false);
      queue_gap = (fun ~active:_ ~target_epoch:_ ~reason:_ -> failwith "unexpected gap");
      clear_state_attested = (fun () -> ());
      log_already = (fun ~current_epoch:_ ~head:_ -> ());
      log_defer = (fun _ _ -> ());
      preflight = (fun () -> if !blocked then Error "anchor read failed" else Ok ());
      defer = (fun reason -> finality.defer_apply ~epoch ~reason);
      apply = (fun () -> incr applies; head := epoch; Lwt.return Checked.Apply_done);
      retry = (fun () -> failwith "unexpected busy retry");
    } ~consensus_mode:true ~current_epoch:epoch in
  let saved = ref 0 in
  let before_apply set value =
    expect "apply proof set differs" (set = validator_set);
    expect "apply proof block differs" (value = cert);
    incr saved;
    Lwt.return_unit in
  let runtime = R.create_node ~before_apply (R.node_deps_of_runtime R.{
    committed_epoch_root_raw = (fun requested ->
      if requested = epoch && !head >= epoch then Some cert.header.proposed_state_root else None);
    data_dir = base; bundles = Cache.node_runtime cache; driver_ref = ref None;
    proposal_state = Octra_node_runtime.Consensus_proposal_state.create ();
    catchup_queue = queue; consensus_finalized = ref false; current_epoch = ref epoch;
    committed_head_epoch = (fun () -> !head);
    sleep = (fun _ -> Lwt.bind (Lwt.pause ()) tick);
    read_pre_finalize_root = (fun () -> Some cert.header.prev_state_root);
    read_commit_root = (fun () -> Lwt.return (Some cert.header.proposed_state_root));
    read_local_root_raw = (fun () -> Lwt.return
      (if !head = epoch then cert.header.proposed_state_root else cert.header.prev_state_root));
    apply_timeout_seconds = 0.1;
    stall_timeout_seconds = 0.2;
    require_sync = (fun _ -> failwith "unexpected sync replacement");
    fatal_exit = (fun () -> failwith "unexpected retry exit");
    catchup_active = ref false; runtime_state = state;
    set_state_attested = (fun ~head ~root ->
      incr attested; Runtime.set_state_attested state ~head ~root);
    finality;
  }) in
  let complete work =
    let finished = Lwt_main.run (Lwt.pick [
      Lwt.map (fun () -> true) work;
      Lwt.map (fun () -> false) (Lwt_unix.sleep 120.)]) in
    expect "deferred apply holds recovery loop" finished in
  complete (runtime.apply_finalized ~validator_set cert);
  expect "apply skipped proof save" (!saved = 1);
  expect "deferred apply advanced state" (!head = epoch - 1 && !applies = 0);
  expect "deferred apply published attestation" (!attested = 0);
  expect "deferred apply lost certificate" (Journal.pending base);
  expect "deferred apply did not quarantine" (Runtime.quarantine_active state);
  complete (runtime.replay_stashed_while_safe ~source:"test_retry");
  expect "failed retry cleared certificate" (Journal.pending base && !applies = 0);
  if foreign then begin
    ignore (Runtime.clear_quarantine state ~evidence:(Runtime.quarantine_reason state));
    ignore (Runtime.enter_quarantine state ~epoch ~reason:"operator hold")
  end;
  if missing then store_bundle ();
  blocked := false;
  let before_retry = !saved in
  complete (runtime.replay_stashed_while_safe ~source:"test_recovered");
  expect "retry skipped proof save" (!saved = before_retry + 1);
  expect "recovered apply did not advance exactly once" (!head = epoch && !applies = 1);
  expect "recovered apply did not attest root" (!attested = 1);
  expect "recovered apply changed another quarantine"
    (Runtime.quarantine_active state = foreign);
  expect "recovered apply kept pending certificate" (not (Journal.pending base));
  expect "recovered apply lost history"
    (match Journal.read_committed_epoch ~chain_id:cert.chain_id ~epoch:cert.epoch_id base with
     | Journal.Valid record -> record.finalize.proposal_id = cert.proposal_id
     | _ -> false);
  complete (runtime.replay_stashed_while_safe ~source:"test_repeat");
  expect "completed block applied twice" (!applies = 1);
  let saved_once = !saved in
  complete (runtime.apply_finalized ~validator_set cert);
  expect "completed block required proof again" (!saved = saved_once)

let check_apply_root (cert : Types.finalize) =
  let module Post = Octra_node_runtime.Consensus_post_finalize in
  let published = ref 0 and exits = ref 0 in
  let publish () = incr published in
  let deps = Post.{
    deactivate_gap = (fun () -> ()); set_consensus_finalized = ignore;
    committed_head_epoch = (fun () -> Int64.to_int cert.epoch_id);
    apply_error = (fun _ -> None); sleep = (fun _ -> Lwt.return_unit);
    read_pre_finalize_root = (fun () -> Some cert.header.prev_state_root);
    read_commit_root = (fun () -> Lwt.return (Some "changed"));
    read_local_root_raw = (fun () -> Lwt.return "wrong root");
    commit_finality_journal = publish;
    remove_pending_finalized = (fun ~epoch:_ -> publish ());
    set_state_attested = (fun ~head:_ ~root:_ -> publish ());
    apply_timeout_seconds = 1.; fatal_exit = (fun () -> incr exits);
  } in
  expect "wrong root accepted after retry"
    (try ignore (Lwt_main.run (Post.run deps ~epoch_id:cert.epoch_id
      ~proposed_root:cert.header.proposed_state_root)); false
     with Failure reason -> reason = "post-finalize root mismatch");
  expect "wrong root published or did not stop" (!published = 0 && !exits = 1)

let check_apply_wait (cert : Types.finalize) =
  let module Post = Octra_node_runtime.Consensus_post_finalize in
  List.iter (fun completes ->
    let now = ref 0. and published = ref 0 and exits = ref 0 in
    let epoch = Int64.to_int cert.epoch_id in
    let deps = Post.{
      deactivate_gap = (fun () -> ()); set_consensus_finalized = ignore;
      committed_head_epoch = (fun () -> if completes && !now >= 0.15 then epoch else epoch - 1);
      apply_error = (fun _ -> None);
      sleep = (fun delay -> now := !now +. delay; Lwt.return_unit);
      read_pre_finalize_root = (fun () -> Some cert.header.prev_state_root);
      read_commit_root = (fun () -> Lwt.return_some cert.header.proposed_state_root);
      read_local_root_raw = (fun () -> Lwt.return cert.header.proposed_state_root);
      commit_finality_journal = (fun () -> incr published);
      remove_pending_finalized = (fun ~epoch:_ -> incr published);
      set_state_attested = (fun ~head:_ ~root:_ -> incr published);
      apply_timeout_seconds = 0.1; fatal_exit = (fun () -> incr exits);
    } in
    let result = try
      Some (Lwt_main.run (Post.run ~now:(fun () -> !now) deps
        ~epoch_id:cert.epoch_id ~proposed_root:cert.header.proposed_state_root))
      with Failure reason when reason = "finalized apply made no progress" -> None in
    expect "apply deadline released writer" (result <> Some (Post.Deferred "finalized apply deadline"));
    if completes then
      expect "slow successful writer was stopped" (result = Some Post.Applied && !exits = 0 && !published = 3)
    else
      expect "stalled writer published state" (result = None && !exits = 1 && !published = 0))
    [false; true]

let check_slow_apply validator_set (cert : Types.finalize) next bundle =
  let module R = Octra_node_runtime.Consensus_finality_runtime in
  let module State = Octra_node_runtime.Consensus_finality_state in
  let module Runtime = Octra_node_runtime.Consensus_runtime_state in
  let base = Test_workspace.unique_dir "slow-apply" in
  let finality = State.callbacks (State.create ()) in
  let epoch = Int64.to_int cert.epoch_id in
  let head = ref (epoch - 1) in
  let ticks = ref 0 and applies = ref 0 and exits = ref 0 and attested = ref 0 in
  let committing, commit_seen = Lwt.wait () in
  let release, commit_done = Lwt.wait () in
  let queued_commit, queued_seen = Lwt.wait () in
  let queued_release, queued_done = Lwt.wait () in
  let await label signal =
    let seen = Lwt_main.run (Lwt.pick [
      Lwt.map (fun () -> true) (Lwt.protected signal);
      Lwt.map (fun () -> false) (Lwt_unix.sleep 120.);
    ]) in
    expect label seen in
  let cache = Cache.create ~cap:4 in
  List.iter (fun (value : Types.finalize) ->
    if value.epoch_id = cert.epoch_id then
      finality.store_finalized_with_set ~epoch:(Int64.to_int value.epoch_id) ~validator_set value;
    ignore ((Cache.node_runtime cache).restore_members ~proposal_id:value.proposal_id ~tx_hashes:(List.map Tx.request_id bundle.Journal.txs)
      ~txs:bundle.txs ~receipts_json:bundle.receipts_json)) [cert; next];
  let root () = if !head < epoch then cert.header.prev_state_root
    else if !head = epoch then cert.header.proposed_state_root
    else next.header.proposed_state_root in
  let state = Runtime.create () in
  let runtime = R.create_node (R.node_deps_of_runtime R.{
    committed_epoch_root_raw = (fun _ -> None);
    data_dir = base; bundles = Cache.node_runtime cache; driver_ref = ref None;
    proposal_state = Octra_node_runtime.Consensus_proposal_state.create ();
    catchup_queue = Octra_node_runtime.Consensus_catchup_queue.create ();
    consensus_finalized = ref false; current_epoch = ref epoch;
    committed_head_epoch = (fun () -> !head);
    sleep = (fun _ ->
      incr ticks;
      if !ticks mod 8 = 0 then begin incr applies; incr head end;
      Lwt.pause ());
    read_pre_finalize_root = (fun () -> Some (root ()));
    read_commit_root = (fun () ->
      if !head = epoch then begin
        if Lwt.is_sleeping committing then Lwt.wakeup_later commit_seen ();
        Lwt.map (fun () -> Some (root ())) release
      end else if !head = epoch + 1 then begin
        if Lwt.is_sleeping queued_commit then Lwt.wakeup_later queued_seen ();
        Lwt.map (fun () -> Some (root ())) queued_release
      end else Lwt.return (Some (root ())));
    read_local_root_raw = (fun () -> Lwt.return (root ()));
    apply_timeout_seconds = 0.1;
    stall_timeout_seconds = 0.2;
    require_sync = (fun _ -> failwith "slow apply requested replacement");
    fatal_exit = (fun () -> incr exits);
    catchup_active = ref false; runtime_state = state;
    set_state_attested = (fun ~head ~root ->
      incr attested; Runtime.set_state_attested state ~head ~root);
    finality;
  }) in
  let first = runtime.apply_finalized ~validator_set cert in
  let second = runtime.apply_finalized ~validator_set next in
  await "active commit did not start" committing;
  let drain = runtime.drain_pending () in
  expect "drain did not join active commit" (Lwt.is_sleeping drain);
  Lwt.wakeup_later commit_done ();
  await "queued commit did not start" queued_commit;
  expect "drain skipped queued commit" (Lwt.is_sleeping drain);
  Lwt.wakeup_later queued_done ();
  let completed = Lwt_main.run (Lwt.pick [
    Lwt.map (fun _ -> true) (Lwt.join [first; second; drain]);
    Lwt.map (fun () -> false) (Lwt_unix.sleep 120.)]) in
  expect "slow apply did not finish both heights" completed;
  expect "slow apply released its height early" (!head = epoch + 1 && !applies = 2);
  expect "slow apply caused a journal conflict" (!exits = 0);
  expect "slow apply skipped root checks" (!attested = 2);
  expect "slow apply kept pending journal" (not (Journal.pending base));
  expect "slow apply was treated as refusal" (not (Runtime.quarantine_active state));
  List.iter (fun (value : Types.finalize) ->
    expect "slow apply lost history" (match Journal.read_committed_epoch
      ~chain_id:value.chain_id ~epoch:value.epoch_id base with
      | Journal.Valid saved -> saved.finalize.proposal_id = value.proposal_id
      | _ -> false)) [cert; next]

let check_hashes () =
  Mirage_crypto_rng_unix.use_default ();
  let keys = List.init 4 (fun i ->
    let key, pub = Mirage_crypto_ec.Ed25519.generate () in
    Types.{ address = "member" ^ string_of_int i;
      pubkey = Mirage_crypto_ec.Ed25519.pub_to_octets pub }, key) in
  let validator_set = Types.make_validator_set (List.map fst keys) in
  let member, key = List.hd keys in
  let public = Base64.encode_exn member.Types.pubkey in
  let tx = Octra_core.Tx_signature.sign (Network "journal-hash")
    Tx.{ from = Octra_core.Crypto.Address.address_from_pubkey public; to_ = "receiver"; amount = Z.one;
      nonce = 1; ou = Z.of_int 1_000; timestamp = 1.; signature = "";
      public_key = Some public; message = None; op_type = Standard; encrypted_data = None }
    (Base64.encode_exn (Mirage_crypto_ec.Ed25519.priv_to_octets key)) in
  let hash = Tx.hash tx in
  let raw = Digestif.SHA256.(to_raw_string (of_hex hash)) in
  let header = Types.{
    proto_version = proto_version_current; chain_id = "journal-hash"; epoch_id = 12L;
    prev_state_root = String.make 32 'a';
    tx_list_hash = Octra_consensus.C_engine.tx_list_hash_for_header [hash];
    receipt_root = Hash.receipt_root []; proposed_state_root = String.make 32 'b';
    parent_commit_hash = Octra_net.Hash_domain.nil_hash;
    creator_addr = "member0"; txid_hi = 1L; ts = 1.;
  } in
  let signed ?(round = 0) (header : Types.epoch_header) =
    let proposal_id = Hash.proposal_id header in
    let votes = List.map (fun (validator, key) ->
      let vote = Types.{ chain_id = header.chain_id; epoch_id = header.epoch_id; round;
        vote_type = Precommit; proposal_id; validator = validator.address; signature = "" } in
      { vote with signature = Mirage_crypto_ec.Ed25519.sign ~key (Hash.vote_sign_bytes vote) }) keys in
    Types.{ chain_id = header.chain_id; epoch_id = header.epoch_id; commit_round = round;
      header; proposal_id; precommits = votes; parent_commit = None }
  in
  let finalize = signed header in
  let bundle = Journal.{ tx_hashes = [raw]; txs = [Tx.Exact tx]; receipts_json = [] } in
  check_refetch ~via_range:true (Test_workspace.unique_dir "range-bundle")
    validator_set finalize bundle;
  check_set_drop validator_set finalize bundle;
  check_bad_drop validator_set finalize;
  check_rebind validator_set finalize (signed ~round:1 header) bundle;
  check_stage_order validator_set finalize
    (signed { header with proposed_state_root = String.make 32 'c' }) bundle;
  let next = signed { header with epoch_id = 13L; txid_hi = 2L;
    prev_state_root = header.proposed_state_root; proposed_state_root = String.make 32 'd' } in
  check_live_round validator_set finalize (signed ~round:1 header) next bundle;
  check_live_round ~worker:true validator_set finalize (signed ~round:1 header) next bundle;
  check_live_round ~reverse:true validator_set finalize (signed ~round:1 header) next bundle;
  check_apply_retry validator_set finalize bundle;
  check_apply_retry ~foreign:true validator_set finalize bundle;
  check_apply_retry ~missing:true validator_set finalize bundle;
  check_slow_apply validator_set finalize
    (signed { header with epoch_id = 13L; txid_hi = 2L;
      prev_state_root = header.proposed_state_root; proposed_state_root = String.make 32 'd' }) bundle;
  check_apply_root finalize;
  check_apply_wait finalize;
  check_bundle_deadline validator_set finalize;
  check_bundle_deadline ~done_early:true validator_set finalize;
  check_pending validator_set finalize
    (signed { header with epoch_id = 13L; prev_state_root = header.proposed_state_root }) bundle;
  check_quorum validator_set finalize (signed ~round:1 header) bundle;
  check_seed_log finalize;
  check_join_gate validator_set finalize bundle
    (signed { header with tx_list_hash = Octra_consensus.C_engine.tx_list_hash_for_header [] });
  check_seed_faults validator_set finalize
    (signed { header with proposed_state_root = String.make 32 'c' });
  check_conflict validator_set finalize
    (signed { header with proposed_state_root = String.make 32 'c' });
  let base = Test_workspace.unique_path "journal_hash" in
  Unix.mkdir base 0o750;
  Journal.persist_certificate base ~validator_set finalize;
  Journal.persist_bundle base finalize bundle;
  Journal.persist_bundle base finalize { bundle with tx_hashes = [hash] };
  let file = Filename.concat base "finality/pending_finalized.json" in
  let saved = read_file file |> Yojson.Safe.from_string in
  let open Yojson.Safe.Util in
  expect "writer uses hexadecimal hashes"
    (saved |> member "bundle" |> member "tx_hashes" = `List [`String hash]);
  check_record base header.chain_id validator_set;
  let legacy digest =
    match saved with
    | `Assoc fields -> `Assoc (List.map (fun (name, value) ->
      if name <> "bundle" then name, value
      else match value with
        | `Assoc fields -> name, `Assoc (List.map (fun (name, value) ->
          name, if name = "tx_hashes" then `List [`String digest] else value) fields)
        | _ -> failwith "bundle object") fields)
    | _ -> failwith "record object"
  in
  write_file file (Yojson.Safe.to_string (legacy raw));
  check_record base header.chain_id validator_set;
  Journal.persist_bundle base finalize bundle;
  write_file file (Yojson.Safe.to_string (legacy (String.make 32 'x')));
  expect "different digest refused"
    (match Journal.read_validated ~chain_id:header.chain_id ~validator_set base with
     | Journal.Invalid _ -> true | _ -> false);
  write_file file (Yojson.Safe.to_string saved);
  check_finish base validator_set finalize

let check_saved record anchor =
  let json = read_file record |> Yojson.Safe.from_string in
  let trust = read_file anchor |> Yojson.Safe.from_string in
  let open Yojson.Safe.Util in
  let decode json = json |> member "finalize" |> to_string |> Base64.decode_exn |> Codec.decode_finalize in
  let cert = decode json in
  let known = decode trust in
  expect "independent certificate commitment" (Journal.same_block cert known);
  let validator_set = trust |> member "validator_set" |> to_string
    |> Base64.decode_exn |> Codec.decode_validator_set in
  let base = Test_workspace.unique_path "journal_record" in
  Unix.mkdir base 0o750;
  Journal.persist_certificate base ~validator_set cert;
  write_file (Filename.concat base "finality/pending_finalized.json") (read_file record);
  check_record base cert.chain_id validator_set;
  check_finish base validator_set cert;
  Printf.printf "status = pass epoch = %Ld gate = journal_record\n%!" cert.epoch_id

let check_apply_recovery () =
  let module Runtime = Octra_node_runtime.Consensus_runtime_state in
  let evidence = "direct_finalized_apply:root_verified" in
  let check reason ~needs_attestation =
    let state = Runtime.create () in
    ignore (Runtime.enter_quarantine state ~epoch:42 ~reason);
    expect "unproved report keeps quarantine"
      (match Runtime.clear_quarantine state ~evidence:"rpc_read" with
       | Runtime.Refused _ -> true
       | _ -> false);
    if needs_attestation then
      Runtime.set_state_attested state ~head:42 ~root:"root";
    expect "proved apply clears quarantine"
      (Runtime.clear_quarantine state ~evidence = Runtime.Cleared)
  in
  check "catchup_failed:root" ~needs_attestation:false;
  check "catchup_apply_failed:root" ~needs_attestation:false;
  check "finalized_bundle_unavailable:42" ~needs_attestation:true;
  let state = Runtime.create () in
  ignore (Runtime.enter_quarantine state ~epoch:42
    ~reason:"finalized_bundle_unavailable:43");
  Runtime.set_state_attested state ~head:42 ~root:"root";
  expect "earlier attestation keeps quarantine"
    (match Runtime.clear_quarantine state ~evidence with
     | Runtime.Refused _ -> true
     | _ -> false);
  let held = Runtime.create () in
  ignore (Runtime.enter_quarantine held ~epoch:42 ~reason:"operator hold");
  Runtime.set_state_attested held ~head:42 ~root:"root";
  expect "operator hold survives direct apply"
    (match Runtime.clear_quarantine held ~evidence with
     | Runtime.Refused _ -> true
     | _ -> false)

let () =
  check_hashes ();
  check_apply_recovery ();
  begin match Array.to_list Sys.argv with
  | [_] -> ()
  | [_; record; anchor] -> check_saved record anchor
  | _ -> invalid_arg "expected record and anchor paths"
  end;
  Printf.printf "status = pass test = journal_hash\n%!"