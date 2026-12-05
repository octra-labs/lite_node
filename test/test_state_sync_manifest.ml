(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Checkpoint = Octra_bootstrap.State_sync_checkpoint
module Manifest = Octra_bootstrap.State_sync_manifest
module Journal = Octra_bootstrap.State_sync_journal
module Sync_anchor = Octra_bootstrap.Sync_anchor
module Verify = Octra_bootstrap.State_sync_verify
module C_config = Octra_consensus.C_config
module C_hash = Octra_consensus.C_hash
module C_types = Octra_consensus.C_types

let fail message =
  failwith ("test_state_sync_manifest: " ^ message)

let expect_ok = function
  | Ok value -> value
  | Error reason -> fail reason

let expect_error = function
  | Error _ -> ()
  | Ok _ -> fail "expected error"

let sha value =
  Digestif.SHA256.(digest_string value |> to_hex)

let raw_sha value =
  Digestif.SHA256.(digest_string value |> to_raw_string)

let raw_hex value =
  String.init 32 (fun index ->
    Char.chr (int_of_string ("0x" ^ String.sub value (index * 2) 2)))

let wallet seed =
  let private_raw = String.make 32 (Char.chr seed) in
  let private_key =
    match Mirage_crypto_ec.Ed25519.priv_of_octets private_raw with
    | Ok key -> key
    | Error _ -> fail "private key creation failed"
  in
  let public_key =
    Mirage_crypto_ec.Ed25519.pub_of_priv private_key
    |> Mirage_crypto_ec.Ed25519.pub_to_octets
    |> Base64.encode_exn
  in
  let address = Octra_core.Crypto.Address.address_from_pubkey public_key in
  Octra_core.Crypto.Wallet.{
    priv = Base64.encode_exn private_raw;
    pub = public_key;
    address;
  }

let signer_set wallets =
  wallets
  |> List.map (fun wallet ->
    Octra_consensus.C_types.{
      address = wallet.Octra_core.Crypto.Wallet.address;
      pubkey = wallet.pub;
    })
  |> Octra_consensus.C_types.make_validator_set

let raw_signer_set wallets =
  wallets
  |> List.map (fun wallet ->
    C_types.{
      address = wallet.Octra_core.Crypto.Wallet.address;
      pubkey = Base64.decode_exn wallet.pub;
    })
  |> C_types.make_validator_set

let sample_checkpoint validators =
  Checkpoint.{
    chain_id = "octra-devnet-bft";
    epoch = 123L;
    state_root = sha "state";
    ledger_state_root =
      "ffb10d4fe86ad4254806e180b11835cfee1f31376f0b0548ff715b329941fb9377435fc8998ec8d01547bfd0313accfb0f670d5a9efaba30edd4e521bafb0c2f";
    txid_hi = 99L;
    config_hash = sha "config";
    validator_set_hash = Manifest.set_hash validators;
    quorum_cert_hash = Some (sha "qc");
    epoch_index_hash = Some (sha "index");
    epoch_index_root = Some (sha "index-root");
    created_at = 1_000L;
    valid_until = 2_000L;
  }

let manifest_of_paths checkpoint_hash paths =
  let files =
    List.map (fun path ->
      let payload = "state-sync-payload:" ^ path in
      let chunk = Manifest.{
        index = 0;
        offset = 0L;
        size = String.length payload;
        sha256 = sha payload;
      } in
      Manifest.{
        path;
        size = Int64.of_int (String.length payload);
        sha256 = sha payload;
        chunks = [chunk];
      }) paths
  in
  let total_size =
    List.fold_left (fun total file -> Int64.add total file.Manifest.size) 0L files
  in
  let initial = Manifest.{
    checkpoint_hash;
    snapshot_id = checkpoint_hash;
    irmin_commit = Some (String.make 128 'a');
    chunk_size = Manifest.chunk_size_min;
    total_size;
    file_count = List.length files;
    chunk_count = List.length files;
    chunks_root = String.make 64 '0';
    files;
  } in
  { initial with chunks_root = Manifest.chunks_root initial.files }

let sample_manifest checkpoint_hash =
  manifest_of_paths checkpoint_hash [
    "HEAD.json";
    "chaindata/epochlog/epochs.dat";
    "chaindata/txlog/seg000000.dat";
    "irmin_store/index/log";
    "irmin_store/store.0.suffix";
    "irmin_store/store.branches";
    "irmin_store/store.control";
    "irmin_store/store.dict";
    "state_root";
  ]

let sample_reference_manifest checkpoint_hash =
  manifest_of_paths checkpoint_hash [
    "HEAD.json";
    "ledger.dat";
    "ready_roots";
    "state_root";
  ]

let signed_vote wallet (header : C_types.epoch_header) proposal_id =
  let unsigned = C_types.{
    chain_id = header.chain_id;
    epoch_id = header.epoch_id;
    round = 2;
    vote_type = Precommit;
    proposal_id;
    validator = wallet.Octra_core.Crypto.Wallet.address;
    signature = String.make 64 '\000';
  } in
  let private_raw = Base64.decode_exn wallet.priv in
  C_types.{
    unsigned with
    signature =
      C_hash.sign_ed25519
        ~priv_raw:private_raw
        ~msg:(C_hash.vote_sign_bytes unsigned);
  }

let finalized_certificate wallets =
  let validators = signer_set wallets in
  let active = raw_signer_set wallets in
  let exporters = signer_set [List.hd wallets] in
  let ledger_root =
    "ffb10d4fe86ad4254806e180b11835cfee1f31376f0b0548ff715b329941fb9377435fc8998ec8d01547bfd0313accfb0f670d5a9efaba30edd4e521bafb0c2f"
  in
  let index_root = sha "index-root" in
  let state_root =
    Octra_core.Epoch_index_commitment.folded_state_root
      ~ledger_state_root:ledger_root
      ~epoch_index_root:index_root
  in
  let header = C_types.{
    proto_version = proto_version_current;
    chain_id = "octra-devnet-bft";
    epoch_id = 123L;
    prev_state_root = raw_sha "finalized-parent";
    tx_list_hash = C_hash.tx_list_hash [];
    receipt_root = C_hash.receipt_root [];
    proposed_state_root = raw_hex state_root;
    parent_commit_hash = Octra_net.Hash_domain.nil_hash;
    creator_addr = (List.hd wallets).Octra_core.Crypto.Wallet.address;
    txid_hi = 99L;
    ts = 1_000.;
  } in
  let proposal_id = C_hash.proposal_id header in
  let finalize = C_types.{
    chain_id = header.chain_id;
    epoch_id = header.epoch_id;
    commit_round = 2;
    header;
    proposal_id;
    precommits =
      wallets
      |> List.filteri (fun index _ -> index < 4)
      |> List.map (fun wallet -> signed_vote wallet header proposal_id);
    parent_commit = None;
  } in
  let checkpoint = Checkpoint.{
    chain_id = header.chain_id;
    epoch = header.epoch_id;
    state_root;
    ledger_state_root = ledger_root;
    txid_hi = header.txid_hi;
    config_hash = sha "config";
    validator_set_hash =
      C_config.validator_set_hash active
      |> Checkpoint.raw_to_hex;
    quorum_cert_hash = Some (Sync_anchor.finalize_hash finalize);
    epoch_index_hash = Some (sha "index");
    epoch_index_root = Some index_root;
    created_at = 1_000L;
    valid_until = 2_000L;
  } in
  let checkpoint_hash = expect_ok (Checkpoint.hash checkpoint) in
  let manifest = sample_reference_manifest checkpoint_hash in
  let manifest_digest = expect_ok (Manifest.manifest_hash manifest) in
  let finality_blob =
    Sync_anchor.make ~steps:[] ~finalize ~validator_set:active
    |> Sync_anchor.encode
  in
  let exporter_signature =
    expect_ok (Manifest.make_exporter_signature ~wallet:(List.hd wallets) manifest)
  in
  validators, active, finalize, exporters, Manifest.{
    checkpoint;
    checkpoint_hash;
    authority = Finalized finality_blob;
    manifest;
    manifest_hash = manifest_digest;
    exporter_signatures = [exporter_signature];
  }

let certificate wallets exporter_count =
  let validators = signer_set wallets in
  let exporters = signer_set [List.hd wallets] in
  let checkpoint = sample_checkpoint validators in
  let checkpoint_hash = expect_ok (Checkpoint.hash checkpoint) in
  let manifest = sample_manifest checkpoint_hash in
  let manifest_digest = expect_ok (Manifest.manifest_hash manifest) in
  let quorum_signatures =
    wallets
    |> List.filteri (fun index _ -> index < 4)
    |> List.map (fun wallet ->
      expect_ok (Manifest.make_checkpoint_signature ~wallet checkpoint))
    |> List.sort (fun left right ->
      String.compare left.Checkpoint.signer right.signer)
  in
  let exporter_signature =
    if exporter_count = 1 then
      expect_ok (Manifest.make_exporter_signature ~wallet:(List.hd wallets) manifest)
    else
      expect_ok (Manifest.make_exporter_signature ~wallet:(List.nth wallets 1) manifest)
  in
  validators, exporters, Manifest.{
    checkpoint;
    checkpoint_hash;
    authority = Checkpoint_quorum quorum_signatures;
    manifest;
    manifest_hash = manifest_digest;
    exporter_signatures = [exporter_signature];
  }

let test_certificate () =
  let wallets = List.init 5 (fun index -> wallet (index + 1)) in
  let validators, exporters, valid = certificate wallets 1 in
  ignore (expect_ok (Manifest.verify_certificate
    ~validator_set:validators
    ~exporter_set:exporters
    valid));
  expect_error (Manifest.verify_reference_certificate
    ~validator_set:validators
    ~exporter_set:exporters
    valid);
  let checkpoint_signatures = Manifest.checkpoint_signatures valid in
  let short = {
    valid with
    authority = Checkpoint_quorum (List.filteri
      (fun index _ -> index < 3)
      checkpoint_signatures);
  } in
  expect_error (Manifest.verify_certificate
    ~validator_set:validators
    ~exporter_set:exporters
    short);
  let duplicate =
    match checkpoint_signatures with
    | first :: rest -> {
        valid with
        authority = Checkpoint_quorum (first :: first :: rest);
      }
    | [] -> fail "checkpoint signatures missing"
  in
  expect_error (Manifest.verify_certificate
    ~validator_set:validators
    ~exporter_set:exporters
    duplicate);
  let _, _, wrong_exporter = certificate wallets 0 in
  expect_error (Manifest.verify_certificate
    ~validator_set:validators
    ~exporter_set:exporters
    wrong_exporter);
  let mutated = {
    valid with
    checkpoint = { valid.checkpoint with epoch = 124L };
  } in
  expect_error (Manifest.verify_certificate
    ~validator_set:validators
    ~exporter_set:exporters
    mutated);
  List.iter (fun certificate ->
    let expected = Manifest.verify_certificate ~validator_set:validators ~exporter_set:exporters certificate in
    let yielded = ref false in
    let tick = Lwt.map (fun () -> yielded := true) (Lwt.pause ()) in
    let actual = Lwt_main.run (Lwt.bind
      (Manifest.verify_certificate_lwt ~validator_set:validators ~exporter_set:exporters certificate)
      (fun result ->
        if not !yielded then fail "certificate verification did not yield";
        Lwt.map (fun () -> result) tick)) in
    if actual <> expected then fail "certificate verification paths differ")
    [valid; short; duplicate; wrong_exporter; mutated]

let test_reference_format () =
  let wallets = List.init 5 (fun index -> wallet (index + 1)) in
  let _, _, certificate = certificate wallets 1 in
  let encoded = Manifest.certificate_json certificate in
  begin
    match encoded with
    | `Assoc fields ->
        begin
          match List.assoc_opt "version" fields with
          | Some (`String "octra-state-sync") -> ()
          | _ -> fail "state sync format changed"
        end
    | _ -> fail "certificate JSON is not an object"
  end;
  ignore (expect_ok (Manifest.parse_certificate_json encoded));
  let renamed =
    match encoded with
    | `Assoc fields ->
        `Assoc (
          ("version", `String "unsupported-format")
          :: List.remove_assoc "version" fields)
    | _ -> fail "certificate JSON is not an object"
  in
  expect_error (Manifest.parse_certificate_json renamed)

let test_finalized_anchor () =
  let wallets = List.init 5 (fun index -> wallet (index + 1)) in
  let validators, active, finalize, exporters, certificate =
    finalized_certificate wallets
  in
  ignore (expect_ok (Manifest.verify_certificate
    ~validator_set:validators
    ~exporter_set:exporters
    certificate));
  ignore (expect_ok (Manifest.verify_reference_certificate
    ~validator_set:validators
    ~exporter_set:exporters
    certificate));
  let encoded_set = expect_ok (Sync_anchor.encoded_validator_set active) in
  if C_config.validator_set_hash encoded_set = C_config.validator_set_hash active then
    fail "finality validator encoding did not change representation";
  let encoded = Option.get (Manifest.finality certificate) in
  ignore (expect_ok (Sync_anchor.verify
    ~validator_set:validators
    certificate.checkpoint
    encoded));
  let other_validators =
    List.init 5 (fun index -> wallet (index + 11))
    |> signer_set
  in
  expect_error (Sync_anchor.verify
    ~validator_set:other_validators
    certificate.checkpoint
    encoded);
  expect_error (Sync_anchor.verify
    ~validator_set:validators
    { certificate.checkpoint with state_root = sha "other-state" }
    encoded);
  expect_error (Sync_anchor.verify
    ~validator_set:validators
    { certificate.checkpoint with ledger_state_root = String.make 128 'b' }
    encoded);
  expect_error (Sync_anchor.verify
    ~validator_set:validators
    { certificate.checkpoint with epoch_index_root = Some (sha "other-index") }
    encoded);
  expect_error (Sync_anchor.verify
    ~validator_set:validators
    { certificate.checkpoint with txid_hi = 100L }
    encoded);
  expect_error (Sync_anchor.verify
    ~validator_set:validators
    { certificate.checkpoint with validator_set_hash = sha "other-set" }
    encoded);
  expect_error (Sync_anchor.verify
    ~validator_set:validators
    { certificate.checkpoint with quorum_cert_hash = Some (sha "other-qc") }
    encoded);
  ignore (expect_ok (Sync_anchor.decode encoded));
  let first_vote = List.hd finalize.precommits in
  let duplicate =
    Sync_anchor.make
      ~steps:[]
      ~finalize:{
        finalize with
        precommits = first_vote :: finalize.precommits;
      }
      ~validator_set:active
  in
  expect_error (Sync_anchor.verify
    ~validator_set:validators
    certificate.checkpoint
    (Sync_anchor.encode duplicate));
  let invalid_vote = C_types.{ first_vote with signature = String.make 64 '\000' } in
  let invalid =
    Sync_anchor.make
      ~steps:[]
      ~finalize:{
        finalize with
        precommits = invalid_vote :: List.tl finalize.precommits;
      }
      ~validator_set:active
  in
  expect_error (Sync_anchor.verify
    ~validator_set:validators
    certificate.checkpoint
    (Sync_anchor.encode invalid));
  let different_active = raw_signer_set (List.init 5 (fun index -> wallet (index + 11))) in
  let foreign =
    Sync_anchor.make ~steps:[] ~finalize ~validator_set:different_active
  in
  expect_error (Sync_anchor.verify
    ~validator_set:validators
    certificate.checkpoint
    (Sync_anchor.encode foreign));
  let trailing =
    Base64.decode_exn encoded ^ "x"
    |> Base64.encode_exn
  in
  expect_error (Sync_anchor.decode trailing);
  List.iter (fun (trusted, checkpoint, encoded) ->
    let expected = Sync_anchor.verify ~validator_set:trusted checkpoint encoded
      |> Result.map Sync_anchor.encode in
    let actual = Lwt_main.run (Sync_anchor.verify_lwt ~validator_set:trusted checkpoint encoded)
      |> Result.map Sync_anchor.encode in
    if actual <> expected then fail "anchor verification paths differ")
    [validators, certificate.checkpoint, encoded;
     other_validators, certificate.checkpoint, encoded;
     validators, {certificate.checkpoint with state_root = sha "other-state"}, encoded;
     validators, {certificate.checkpoint with ledger_state_root = String.make 128 'b'}, encoded;
     validators, {certificate.checkpoint with epoch_index_root = Some (sha "other-index")}, encoded;
     validators, {certificate.checkpoint with txid_hi = 100L}, encoded;
     validators, {certificate.checkpoint with validator_set_hash = sha "other-set"}, encoded;
     validators, {certificate.checkpoint with quorum_cert_hash = Some (sha "other-qc")}, encoded;
     validators, certificate.checkpoint, Sync_anchor.encode duplicate;
     validators, certificate.checkpoint, Sync_anchor.encode invalid;
     validators, certificate.checkpoint, Sync_anchor.encode foreign;
     validators, certificate.checkpoint, trailing];
  let expected = Manifest.verify_certificate ~validator_set:validators ~exporter_set:exporters certificate in
  let actual = Lwt_main.run (Manifest.verify_certificate_lwt
    ~validator_set:validators ~exporter_set:exporters certificate) in
  if actual <> expected then fail "finalized certificate paths differ"

let test_manifest_shape () =
  let wallets = List.init 5 (fun index -> wallet (index + 1)) in
  let checkpoint = sample_checkpoint (signer_set wallets) in
  ignore (expect_ok (Checkpoint.validate checkpoint));
  let legacy = { checkpoint with ledger_state_root = checkpoint.state_root } in
  ignore (expect_ok (Checkpoint.validate legacy));
  let invalid_root = { checkpoint with ledger_state_root = "" } in
  expect_error (Checkpoint.validate invalid_root);
  let missing_index = { checkpoint with epoch_index_hash = None; epoch_index_root = None } in
  expect_error (Checkpoint.validate missing_index);
  let checkpoint_hash = expect_ok (Checkpoint.hash checkpoint) in
  let manifest = sample_reference_manifest checkpoint_hash in
  ignore (expect_ok (Manifest.validate_reference_body manifest));
  ignore
    (expect_ok
       (Manifest.validate_reference_body
          (manifest_of_paths checkpoint_hash [
             "HEAD.json";
             "ledger.dat";
             "pvac/migration_state.json";
             "ready_roots";
             "state_root";
           ])));
  ignore
    (expect_ok
       (Manifest.validate_reference_body { manifest with irmin_commit = None }));
  let replace_path source target =
    let files =
      manifest.files
      |> List.map (fun file ->
        if file.Manifest.path = source then { file with path = target }
        else file)
      |> List.sort (fun left right -> String.compare left.Manifest.path right.path)
    in
    { manifest with files; chunks_root = Manifest.chunks_root files }
  in
  expect_error
    (Manifest.validate_reference_body
       (replace_path "ledger.dat" "chaindata/index/data.mdb"));
  expect_error
    (Manifest.validate_reference_body
       (replace_path "ledger.dat" "chaindata/txlog/seg000000.dat"));
  expect_error
    (Manifest.validate_reference_body
       (replace_path "ledger.dat" "chaindata/epochlog/epochs.dat"));
  expect_error
    (Manifest.validate_reference_body
       (replace_path "ledger.dat" "preverify_receipts/epoch_1.json"));
  expect_error
    (Manifest.validate_reference_body
       (replace_path "ledger.dat" "pvac/noise.kat"));
  expect_error (Manifest.validate_body { manifest with snapshot_id = "operator-name" });
  let file = List.hd manifest.files in
  expect_error (Manifest.validate_body {
    manifest with
    files = [{ file with path = "../HEAD.json" }];
  });
  let chunk = List.hd file.chunks in
  expect_error (Manifest.validate_body {
    manifest with
    files = [{ file with chunks = [{ chunk with offset = 1L }] }];
  });
  let json =
    match Manifest.body_json manifest with
    | `Assoc fields -> `Assoc (("extra", `Bool true) :: fields)
    | _ -> fail "manifest JSON is not an object"
  in
  expect_error (Manifest.parse_body json)

let test_hash32_encoder () =
  let buffer = Buffer.create 64 in
  Buffer.add_string buffer "prefix";
  begin
    match Octra_net.Oce1.put_hash32_checked buffer (String.make 64 'g') with
    | Error _ -> ()
    | Ok () -> fail "non-hex hash32 was accepted"
  end;
  if Buffer.contents buffer <> "prefix" then
    fail "rejected hash32 changed output buffer";
  begin
    match Octra_net.Oce1.hash32_of_hex (String.make 63 'a') with
    | Error _ -> ()
    | Ok _ -> fail "short hash32 was accepted"
  end;
  expect_error (Octra_net.Oce1.hash32_of_hex (String.make 64 'A'));
  let valid = String.make 64 'a' in
  ignore (expect_ok (Octra_net.Oce1.put_hash32_checked buffer valid));
  if Buffer.length buffer <> 38 then fail "valid hash32 encoded with wrong length";
  begin
    match Octra_net.Oce1.put_sig64_checked buffer (String.make 63 's') with
    | Error _ -> ()
    | Ok () -> fail "short sig64 was accepted"
  end;
  if Buffer.length buffer <> 38 then fail "rejected sig64 changed output buffer";
  ignore (expect_ok (Octra_net.Oce1.put_sig64_checked buffer (String.make 64 's')));
  if Buffer.length buffer <> 102 then fail "valid sig64 encoded with wrong length"

let test_historical_anchor () =
  let validators = signer_set (List.init 5 (fun index -> wallet (index + 1))) in
  let index_hash = sha "historical-index" in
  let index_root = sha "historical-root" in
  let ledger_root =
    "ffb10d4fe86ad4254806e180b11835cfee1f31376f0b0548ff715b329941fb9377435fc8998ec8d01547bfd0313accfb0f670d5a9efaba30edd4e521bafb0c2f"
  in
  let state_root =
    Octra_core.Epoch_index_commitment.folded_state_root
      ~ledger_state_root:ledger_root
      ~epoch_index_root:index_root
  in
  let checkpoint = Checkpoint.{
    (sample_checkpoint validators) with
    state_root;
    ledger_state_root = ledger_root;
    epoch_index_hash = Some index_hash;
    epoch_index_root = Some index_root;
  } in
  let proposer = Octra_core.Epochlog.{
    creator_addr = "oct6wMiXWiH5SKkfpXC9RvGEBTyPPMN9NgQxVWPDwjhmtcZ";
    commit_round = 2;
  } in
  let header = Octra_core.Epochlog.{
    empty_epoch_header with
    id = 123;
    state_root;
    start_txid = 97L;
    tx_count = 3;
    proposer;
  } in
  let finality =
    Octra_consensus.Finality_log.make
      ~height:123
      ~round:2
      ~proposal_id:(sha "proposal")
      ~tx_list_hash:(sha "transactions")
      ~state_root
      ~creator_addr:proposer.creator_addr
      ~txid_hi:99L
      ~qc_hash:(sha "qc")
      ~ts:1_000.0
      ()
  in
  let status = Octra_core.Store_chaindata.{
    eic_epoch_id = 123;
    eic_stored_hash = Some index_hash;
    eic_stored_root = Some index_root;
    eic_actual_hash = Some index_hash;
    eic_actual_root = Some index_root;
    eic_ok = true;
    eic_errors = [];
  } in
  ignore (expect_ok (Verify.verify_historical_anchor
    checkpoint header finality status));
  expect_error (Verify.verify_historical_anchor
    { checkpoint with txid_hi = 100L }
    header
    finality
    status);
  expect_error (Verify.verify_historical_anchor
    checkpoint
    header
    { finality with qc_hash = Some (sha "other-qc") }
    status)

let rec remove_tree path =
  try
    match (Unix.lstat path).Unix.st_kind with
    | Unix.S_DIR ->
        Sys.readdir path
        |> Array.iter (fun name ->
          if name <> "." && name <> ".." then
            remove_tree (Filename.concat path name));
        Unix.rmdir path
    | _ -> Unix.unlink path
  with Unix.Unix_error (Unix.ENOENT, _, _) -> ()

let rec mkdir_p path =
  if path = "" || path = "." || Sys.file_exists path then ()
  else begin
    mkdir_p (Filename.dirname path);
    Unix.mkdir path 0o755
  end

let test_journal_suffix root manifest_hash (file : Manifest.file) chunk =
  let write path bytes =
    let output = open_out_bin path in
    Fun.protect ~finally:(fun () -> close_out_noerr output)
      (fun () -> output_string output bytes)
  in
  let read path =
    let input = open_in_bin path in
    Fun.protect ~finally:(fun () -> close_in_noerr input)
      (fun () -> really_input_string input (in_channel_length input))
  in
  let header = Yojson.Safe.to_string (Journal.header_json manifest_hash) in
  let key = Journal.chunk_key file.path chunk in
  let completed = Yojson.Safe.to_string (Journal.chunk_json key) in
  let dropped = Yojson.Safe.to_string (Journal.drop_json key) in
  List.iteri (fun index (bytes, present) ->
    let path = Filename.concat root (Printf.sprintf "suffix-%d.jsonl" index) in
    write path bytes;
    let journal = expect_ok (Journal.open_journal ~path ~manifest_hash) in
    if Journal.is_completed journal file.path chunk <> present then
      fail "journal suffix changed completed prefix";
    if present then Journal.record_invalid journal file.path chunk
    else Journal.record_completed journal file.path chunk;
    let journal = expect_ok (Journal.open_journal ~path ~manifest_hash) in
    if Journal.is_completed journal file.path chunk = present then
      fail "journal append after suffix repair was lost"
  ) [
    header, false;
    header ^ "\n" ^ completed, true;
    header ^ "\n" ^ completed ^ "\n" ^ dropped, false;
    header ^ "\n" ^ completed ^ "\n{", true;
  ];
  let cuts = Filename.concat root "cuts.jsonl" in
  for cut = 0 to String.length dropped do
    write cuts (header ^ "\n" ^ completed ^ "\n" ^ String.sub dropped 0 cut);
    let journal = expect_ok (Journal.open_journal ~path:cuts ~manifest_hash) in
    let present = cut < String.length dropped in
    if Journal.is_completed journal file.path chunk <> present then
      fail "journal cut changed prefix";
    if present then Journal.record_invalid journal file.path chunk
    else Journal.record_completed journal file.path chunk;
    let next = expect_ok (Journal.open_journal ~path:cuts ~manifest_hash) in
    if Journal.is_completed next file.path chunk = present then
      fail "journal cut prevented continuation"
  done;
  let invalid = Filename.concat root "invalid.jsonl" in
  List.iter (fun bytes ->
    write invalid bytes;
    expect_error (Journal.open_journal ~path:invalid ~manifest_hash);
    if read invalid <> bytes then fail "invalid journal was modified"
  ) [
    "{\"version\":";
    header ^ "\n{\n";
    header ^ "\n{\n" ^ completed;
    header ^ "\n" ^ header;
  ];
  let bytes = header ^ "\n" ^ completed ^ "\n{" in
  write invalid bytes;
  expect_error (Journal.open_journal ~path:invalid ~manifest_hash:(sha "other"));
  if read invalid <> bytes then fail "foreign manifest journal was modified";
  let meta = Unix.stat invalid in
  write invalid (bytes ^ "more");
  expect_error (Journal.repair_suffix invalid meta 0);
  if read invalid <> bytes ^ "more" then fail "changed journal was truncated";
  let alias = Filename.concat root "alias.jsonl" in
  Unix.symlink "invalid.jsonl" alias;
  expect_error (Journal.open_journal ~path:alias ~manifest_hash);
  if read invalid <> bytes ^ "more" then fail "journal link target was modified"

let test_journal () =
  let root =
    Filename.concat
      "runtime_data"
      (Printf.sprintf "test_state_sync_manifest_%d" (Unix.getpid ()))
  in
  remove_tree root;
  mkdir_p root;
  let wallets = List.init 5 (fun index -> wallet (index + 1)) in
  let checkpoint = sample_checkpoint (signer_set wallets) in
  let manifest = sample_manifest (expect_ok (Checkpoint.hash checkpoint)) in
  let file = List.hd manifest.files in
  let chunk = List.hd file.chunks in
  let manifest_hash = expect_ok (Manifest.manifest_hash manifest) in
  let journal_path = Filename.concat root "journal.jsonl" in
  let journal =
    expect_ok (Journal.open_journal ~path:journal_path ~manifest_hash)
  in
  Journal.record_completed journal file.path chunk;
  if not (Journal.is_completed journal file.path chunk) then fail "journal completion missing";
  Journal.record_invalid journal file.path chunk;
  let reopened =
    expect_ok (Journal.open_journal ~path:journal_path ~manifest_hash)
  in
  if Journal.is_completed reopened file.path chunk then fail "journal drop missing";
  expect_error (Journal.open_journal ~path:journal_path ~manifest_hash:(sha "other"));
  let torn_path = Filename.concat root "torn.jsonl" in
  let torn = expect_ok (Journal.open_journal ~path:torn_path ~manifest_hash) in
  Journal.record_completed torn file.path chunk;
  let output = open_out_gen [Open_wronly; Open_append; Open_binary] 0o600 torn_path in
  Fun.protect
    ~finally:(fun () -> close_out_noerr output)
    (fun () ->
      output_string output "{\"version\":";
      flush output;
      Unix.fsync (Unix.descr_of_out_channel output));
  let recovered = expect_ok (Journal.open_journal ~path:torn_path ~manifest_hash) in
  if not (Journal.is_completed recovered file.path chunk) then
    fail "journal did not ignore torn final entry";
  Journal.record_invalid recovered file.path chunk;
  let continued = expect_ok (Journal.open_journal ~path:torn_path ~manifest_hash) in
  if Journal.is_completed continued file.path chunk then
    fail "journal lost invalidation after suffix repair";
  Journal.record_completed continued file.path chunk;
  let resumed = expect_ok (Journal.open_journal ~path:torn_path ~manifest_hash) in
  if not (Journal.is_completed resumed file.path chunk) then
    fail "journal lost completion after suffix repair";
  test_journal_suffix root manifest_hash file chunk;
  remove_tree root

let test_snapshot_roots () =
  let root =
    Filename.concat
      "runtime_data"
      (Printf.sprintf "test_state_sync_roots_%d" (Unix.getpid ()))
  in
  remove_tree root;
  let write path value =
    let parent = Filename.dirname path in
    let rec mkdir current =
      if current = "" || current = "." || Sys.file_exists current then ()
      else begin
        mkdir (Filename.dirname current);
        Unix.mkdir current 0o755
      end
    in
    mkdir parent;
    let output = open_out_bin path in
    Fun.protect
      ~finally:(fun () -> close_out_noerr output)
      (fun () -> output_string output value)
  in
  write (Filename.concat root "HEAD.json") "{}";
  write (Filename.concat root "preverify_receipts/epoch_7.json") "{}";
  write (Filename.concat root "chaindata/index/lock.mdb") "lock";
  write (Filename.concat root "chaindata/index.bak_pre_cutover/data.mdb") "backup";
  write (Filename.concat root "irmin_store/store.control") "control";
  write (Filename.concat root "commit_journal.log") "journal";
  write (Filename.concat root "wallet.json") "secret";
  Unix.symlink
    "../wallet.json"
    (Filename.concat root "chaindata/wallet.json");
  let files = Octra_bootstrap.State_sync.list_files root in
  if not (List.mem "preverify_receipts/epoch_7.json" files) then
    fail "preverify receipts are missing from snapshot";
  if List.mem "chaindata/index/lock.mdb" files then fail "LMDB lock entered snapshot";
  if List.mem "chaindata/index.bak_pre_cutover/data.mdb" files then
    fail "backup index entered snapshot";
  if List.mem "irmin_store/store.control" files then fail "Irmin control entered snapshot";
  if List.mem "commit_journal.log" files then fail "commit journal entered snapshot";
  if List.mem "wallet.json" files then fail "wallet entered snapshot";
  if List.mem "chaindata/wallet.json" files then
    fail "wallet symlink entered snapshot";
  write (Filename.concat root ".ready.json") "{}";
  let sealed_files = Octra_bootstrap.State_sync.list_files root in
  if not (List.mem "irmin_store/store.control" sealed_files) then
    fail "sealed Irmin control is missing from snapshot";
  Unix.unlink (Filename.concat root ".ready.json");
  write (Filename.concat root ".compact-ready.json") "{}";
  let compact_files = Octra_bootstrap.State_sync.list_files root in
  if not (List.mem "irmin_store/store.control" compact_files) then
    fail "compact Irmin control is missing from snapshot";
  remove_tree root

let test_chunks () =
  let root =
    Filename.concat
      "runtime_data"
      (Printf.sprintf "test_state_sync_chunks_%d" (Unix.getpid ()))
  in
  remove_tree root;
  mkdir_p root;
  let chunk_size = Manifest.chunk_size_min in
  let path = Filename.concat root "payload.bin" in
  let output = open_out_bin path in
  Fun.protect
    ~finally:(fun () -> close_out_noerr output)
    (fun () ->
      output_string output (String.make chunk_size 'a');
      output_string output (String.make chunk_size 'b');
      output_string output (String.make 17 'c'));
  let _, chunks = Manifest.hash_file_chunks ~chunk_size path in
  begin
    match chunks with
    | [first; second; final] ->
        if first.index <> 0 || first.offset <> 0L || first.size <> chunk_size then
          fail "first chunk offset mismatch";
        if second.index <> 1
           || second.offset <> Int64.of_int chunk_size
           || second.size <> chunk_size then
          fail "second chunk offset mismatch";
        if final.index <> 2
           || final.offset <> Int64.of_int (2 * chunk_size)
           || final.size <> 17 then
          fail "final chunk offset mismatch"
    | _ -> fail "chunk count mismatch"
  end;
  remove_tree root

let test_hash_slices () =
  let root = Filename.concat "runtime_data"
      (Printf.sprintf "sync_hash_%d" (Unix.getpid ())) in
  mkdir_p root;
  let path = Filename.concat root "payload.bin" in
  let quantum = Manifest.hash_slice in
  let check chunk_size size =
    let body = String.init size (fun index -> Char.chr ((index * 17 + 31) land 255)) in
    let output = open_out_bin path in
    Fun.protect ~finally:(fun () -> close_out_noerr output)
      (fun () -> output_string output body);
    let slices = ref [] in
    let yield count = slices := count :: !slices in
    let digest, chunks = Manifest.hash_file_chunks ~yield ~chunk_size path in
    if digest <> sha body then fail "sliced file digest differs";
    let expected = List.init ((size + chunk_size - 1) / chunk_size) (fun index ->
      let offset = index * chunk_size in
      let size = min chunk_size (size - offset) in
      Manifest.{ index; offset = Int64.of_int offset; size;
        sha256 = sha (String.sub body offset size) }) in
    if chunks <> expected then fail "sliced chunk records differ";
    if List.fold_left ( + ) 0 !slices <> size
       || List.exists (fun count -> count <= 0 || count > quantum) !slices then
      fail "hash slice budget differs";
    let direct = Manifest.hash_file_chunks ~chunk_size path in
    if direct <> (digest, chunks) then fail "scheduler changes hash output"
  in
  Fun.protect ~finally:(fun () -> remove_tree root) (fun () ->
    List.iter (fun chunk_size ->
      List.iter (check chunk_size)
        [0; 1; quantum - 1; quantum; quantum + 1;
         chunk_size - 1; chunk_size; chunk_size + 1; 2 * chunk_size + 17])
      [quantum - 1; quantum + 1; Manifest.chunk_size_min; 16 * 1024 * 1024])

let test_image_signature () =
  let root = Filename.concat "runtime_data"
      (Printf.sprintf "image_signature_%d" (Unix.getpid ())) in
  mkdir_p root;
  Fun.protect ~finally:(fun () -> remove_tree root) (fun () ->
    let wallets = List.init 5 (fun index -> wallet (index + 1)) in
    let validators, _, _, exporters, initial = finalized_certificate wallets in
    let path = Filename.concat root "ledger.dat" in
    let with_header header =
      let output = open_out_bin path in
      Fun.protect ~finally:(fun () -> close_out_noerr output)
        (fun () -> output_string output (header ^ String.make 4 '\000'));
      let sha256, chunks = Manifest.hash_file_chunks ~chunk_size:Manifest.chunk_size_min path in
      let files = List.map (fun (file : Manifest.file) ->
        if file.path <> "ledger.dat" then file else
          { file with sha256; chunks; size = (Unix.LargeFile.stat path).Unix.LargeFile.st_size }
      ) initial.manifest.files in
      let manifest = { initial.manifest with files;
        total_size = List.fold_left (fun size (file : Manifest.file) -> Int64.add size file.size) 0L files;
        chunks_root = Manifest.chunks_root files } in
      { initial with manifest; manifest_hash = expect_ok (Manifest.manifest_hash manifest) }
    in
    let original = with_header "octra-ledger-image-3\n" in
    let signature = expect_ok (Manifest.make_exporter_signature
        ~wallet:(List.hd wallets) original.manifest) in
    let original = { original with exporter_signatures = [signature] } in
    ignore (expect_ok (Manifest.verify_reference_certificate
      ~validator_set:validators ~exporter_set:exporters original));
    let changed = with_header "octra-ledger-image-4\n" in
    if changed.manifest_hash = original.manifest_hash then
      fail "image header is outside signed manifest";
    let changed = { changed with exporter_signatures = [signature] } in
    expect_error (Manifest.verify_reference_certificate
      ~validator_set:validators ~exporter_set:exporters changed))

let expect_write_error path json =
  match Manifest.write_json path json with
  | () -> fail "oversized document was published"
  | exception Failure reason when reason = "manifest exceeds size limit" -> ()

let test_json_size () =
  let root = Filename.concat "runtime_data"
      (Printf.sprintf "manifest_size_%d" (Unix.getpid ())) in
  mkdir_p root;
  Fun.protect ~finally:(fun () -> remove_tree root) (fun () ->
    let path = Filename.concat root "current.json" in
    let parse raw = Ok (Yojson.Safe.from_string raw) in
    let sample = `Assoc [
      "text", `String "\195\169\000\n\"\\";
      "items", `List [`Null; `Bool true; `Int 7; `Float 0.5];
    ] in
    Manifest.write_json path sample;
    let bytes = expect_ok (Manifest.load_limited (fun raw -> Ok raw) path) in
    if bytes <> Yojson.Safe.to_string sample ^ "\n" then
      fail "published json bytes differ";
    let check character width =
      let size = Manifest.manifest_limit - 3 in
      let value = String.make (size / width) character
          ^ String.make (size mod width) 'x' in
      let json = `String value in
      Manifest.write_json path json;
      let before = Unix.stat path in
      if before.Unix.st_size <> Manifest.manifest_limit then
        fail "encoded size differs";
      if expect_ok (Manifest.load_limited parse path) <> json then
        fail "exact size document differs";
      let oversized = `String (value ^ "x") in
      expect_write_error path oversized;
      let after = Unix.stat path in
      if after.Unix.st_ino <> before.Unix.st_ino
         || after.Unix.st_size <> before.Unix.st_size
         || expect_ok (Manifest.load_limited parse path) <> json then
        fail "size refusal changed published document";
      let absent = Filename.concat root "absent" in
      expect_write_error (Filename.concat absent "next.json") oversized;
      if Sys.file_exists absent || Sys.readdir root <> [|"current.json"|] then
        fail "size refusal created files";
      Manifest.write_json path (`String "retry");
      if expect_ok (Manifest.load_limited parse path) <> `String "retry" then
        fail "write after refusal differs"
    in
    List.iter (fun (character, width) -> check character width)
      ['x', 1; '"', 2; '\\', 2; '\000', 6])

let test_large_manifest () =
  let root =
    Filename.concat
      "runtime_data"
      (Printf.sprintf "test_state_sync_large_%d" (Unix.getpid ()))
  in
  remove_tree root;
  mkdir_p root;
  let wallets = List.init 5 (fun index -> wallet (index + 1)) in
  let checkpoint = sample_checkpoint (signer_set wallets) in
  let checkpoint_hash = expect_ok (Checkpoint.hash checkpoint) in
  let count = 55_000 in
  let rec make_files index files =
    if index = count then List.rev files
    else
      let path = Printf.sprintf "chaindata/objects/%06d" index in
      let digest = sha path in
      let chunk = Manifest.{
        index = 0;
        offset = 0L;
        size = 1;
        sha256 = digest;
      } in
      let file = Manifest.{
        path;
        size = 1L;
        sha256 = digest;
        chunks = [chunk];
      } in
      make_files (index + 1) (file :: files)
  in
  let files = make_files 0 [] in
  let initial = Manifest.{
    checkpoint_hash;
    snapshot_id = checkpoint_hash;
    irmin_commit = Some (String.make 128 'a');
    chunk_size = Manifest.chunk_size_min;
    total_size = Int64.of_int count;
    file_count = count;
    chunk_count = count;
    chunks_root = String.make 64 '0';
    files;
  } in
  let manifest = {
    initial with
    chunks_root = Manifest.chunks_root files;
  } in
  let draft = Manifest.{
    checkpoint;
    checkpoint_hash;
    manifest;
    manifest_hash = expect_ok (Manifest.manifest_hash manifest);
  } in
  let path = Filename.concat root "draft.json" in
  Fun.protect ~finally:(fun () -> remove_tree root) (fun () ->
    Manifest.write_json path (Manifest.draft_json draft);
    ignore (expect_ok (Manifest.load_draft path) |> Manifest.verify_draft |> expect_ok);
    let files = List.map (fun (file : Manifest.file) ->
      { file with path = file.path ^ String.make 600 'k' }) files in
    let manifest = { manifest with files; chunks_root = Manifest.chunks_root files } in
    let oversized = { draft with manifest;
      manifest_hash = expect_ok (Manifest.manifest_hash manifest) } in
    ignore (expect_ok (Manifest.verify_draft oversized));
    expect_write_error path (Manifest.draft_json oversized);
    if expect_ok (Manifest.load_draft path) <> draft then
      fail "size refusal replaced readable draft";
    if Sys.readdir root <> [|"draft.json"|] then
      fail "size refusal left staged draft")

let test_restored_keys () =
  let module S = Octra_core.Store_irmin in
  let module P = Pvac_ffi in
  let module F = Octra_core.Crypto.FheBalance in
  let run = Lwt_main.run in
  let pk, sk = P.keygen_from_seed (P.default_params ()) (Bytes.make 32 'k') in
  let other, _ = P.keygen_from_seed (P.default_params ()) (Bytes.make 32 'j') in
  let bytes = Bytes.to_string (P.serialize_pubkey pk) in
  let second = Bytes.to_string (P.serialize_pubkey other) in
  let amount = 371L in
  let cipher = F.encode_cipher (P.enc_value_seeded pk sk amount (Bytes.make 32 'c')) in
  let owner = wallet 17 in
  Test_workspace.with_dir "restored_keys" (fun data ->
    let path = Filename.concat data "irmin_store" in
    let using readonly f =
      let store = run (S.open_store ~readonly path) in
      Fun.protect ~finally:(fun () -> run (S.close store)) (fun () -> f store) in
    let root, blob = using false (fun store ->
      run (S.begin_epoch_batch store);
      run (S.set_pvac_pubkey store owner.address bytes);
      run (S.set_pvac_pubkey store (wallet 19).address second);
      run (S.set_encrypted_balance store owner.address cipher);
      run (S.set_encrypted_balance store (wallet 18).address cipher);
      run (S.commit_epoch_batch store "registered keys");
      Option.get (run (S.get_head_hash store)), S.pvac_blob_path store (sha bytes)) in
    let sample = sample_checkpoint (signer_set [owner]) in
    let checkpoint = {sample with ledger_state_root = root} in
    let check label wanted =
      if run (Verify.verify_irmin checkpoint data) <> wanted then
        fail ("restored key result differs: " ^ label) in
    let read () = using true (fun store ->
      let key = Option.get (run (S.get_pvac_pubkey ~registered:true store owner.address)) in
      let opened = expect_ok (P.deserialize_pubkey_result (Bytes.of_string key)) in
      let balance = run (S.get_encrypted_balance store owner.address) in
      let ciphertext = expect_ok (F.decode_cipher ~strict:true balance) in
      if P.dec_value opened sk ciphertext <> amount then fail "restored balance differs") in
    check "registered" (Ok root);
    read ();
    let saved = Filename.concat data "retained.pk" in
    Unix.rename blob saved;
    check "missing" (Error "restored PVAC key is unavailable");
    Out_channel.with_open_bin blob (fun out -> output_string out second);
    check "different" (Error "restored PVAC key hash differs");
    Unix.unlink blob;
    Unix.symlink saved blob;
    check "link" (Error "restored PVAC key is unavailable");
    Unix.unlink blob;
    Unix.rename saved blob;
    check "recovered" (Ok root);
    read ();
    let extra = Filename.concat (Filename.dirname blob) (sha second ^ ".pk") in
    Unix.rename extra saved;
    check "other binding" (Error "restored PVAC key is unavailable");
    Unix.rename saved extra;
    let changed = using false (fun store ->
      run (S.begin_epoch_batch store);
      run (S.write store (S.pvac_hash_path owner.address) (String.uppercase_ascii (sha bytes)));
      run (S.commit_epoch_batch store "invalid reference");
      Option.get (run (S.get_head_hash store))) in
    let changed = {checkpoint with ledger_state_root = changed} in
    if run (Verify.verify_irmin changed data) <> Error "restored PVAC key reference is invalid" then
      fail "invalid restored key reference accepted")

let test_execution_import () =
  let module S = Octra_core.Store_irmin in
  let module E = Octra_core.Epoch_exec in
  let module P = Octra_node_runtime.Consensus_profile in
  let chain_id = "octra-devnet-9871-cluster" in
  let activation = Option.get (Octra_core.Rule_graph.seatless_activation_for_chain chain_id) in
  let epoch = activation.activation_epoch in
  let execution_profile ~chain_id ~epoch = P.execution_profile ~chain_id ~epoch (fun _ -> None) in
  let profile = Option.get (execution_profile ~chain_id ~epoch) in
  if String.length profile <> 32 then fail "execution profile is not raw32";
  let marker epoch profile =
    Some (expect_ok (E.execution_marker_to_string E.{ epoch; profile })) in
  let wrong = String.mapi (fun index value ->
    if index = 0 then Char.chr (Char.code value lxor 1) else value) profile in
  let rec files path = match (Unix.lstat path).Unix.st_kind with
    | Unix.S_REG -> [path, Digest.file path]
    | Unix.S_DIR -> Sys.readdir path |> Array.to_list |> List.sort String.compare
      |> List.concat_map (fun name -> files (Filename.concat path name))
    | _ -> fail "unexpected imported store file" in
  Test_workspace.with_dir "execution_import" (fun root ->
    let check name target last current marker configured root_matches expected =
      let data = Filename.concat root name in
      Unix.mkdir data 0o700;
      let store = Lwt_main.run (S.open_store (Filename.concat data "irmin_store")) in
      let ledger_root, commit = Fun.protect ~finally:(fun () -> Lwt_main.run (S.close store)) (fun () ->
        Lwt_main.run (S.begin_epoch_batch store);
        List.iter (fun (key, value) -> match value with
          | None -> () | Some value -> Lwt_main.run (S.set_meta store key value))
          ["last_epoch", last; "current_epoch", current; E.execution_meta_key, marker];
        Lwt_main.run (S.commit_epoch_batch store "execution import sample");
        Option.get (Lwt_main.run (S.get_head_hash store)), Lwt_main.run (S.get_commit_hash store)) in
      let index = sha "execution import index" in
      let state_root = Octra_core.Epoch_index_commitment.folded_state_root
        ~ledger_state_root:ledger_root ~epoch_index_root:index in
      let head = Octra_node_runtime.Consensus_epoch_commit.head_manifest
        ~generation:target ~state_root ~ledger_root ~irmin_commit:commit ~txid_hi:(-1L)
        ~txlog_seg:0 ~txlog_off:0 ~epochlog_off:0 ~commit_id:"execution-import" ~ts:1.
        ~epoch_index_hash:index ~epoch_index_root:index in
      let checkpoint = Checkpoint.of_head ~chain_id ~config_hash:(sha "config")
        ~validator_set_hash:(sha "validators") ~created_at:1L ~valid_until:2L head in
      let checkpoint = if root_matches then checkpoint
        else { checkpoint with ledger_state_root = String.make 128 '0' } in
      let before = files data in
      let actual = Lwt_main.run (if configured then
        Verify.verify_irmin ~execution_profile checkpoint data
        else Verify.verify_irmin checkpoint data) in
      let wanted = match expected with Ok () -> Ok ledger_root | Error reason -> Error reason in
      if actual <> wanted then fail (name ^ " imported execution result differs");
      if files data <> before then fail (name ^ " import verification changed store files") in
    let number value = Some (string_of_int value) in
    check "prior" (epoch - 1) (number (epoch - 1)) (number epoch) None true true (Ok ());
    check "prior_no_callback" (epoch - 1) (number (epoch - 1)) (number epoch) None false true (Ok ());
    List.iter (fun target ->
      let last = number target and current = number (target + 1) in
      let prefix = string_of_int target ^ "_" in
      check (prefix ^ "authentic") target last current (marker target profile) true true (Ok ());
      check (prefix ^ "missing") target last current None true true
        (Error "execution profile marker is missing");
      check (prefix ^ "profile") target last current (marker target wrong) true true
        (Error "execution profile hash differs");
      check (prefix ^ "epoch") target last current (marker (target - 1) profile) true true
        (Error "execution profile epoch differs");
      check (prefix ^ "callback") target last current (marker target profile) false true
        (Ok ());
      check (prefix ^ "opaque_profile") target last current (marker target wrong) false true
        (Ok ());
      check (prefix ^ "required") target last current None false true
        (Error "execution profile marker is missing");
      check (prefix ^ "wrong_epoch") target last current (marker (target - 1) profile) false true
        (Error "execution profile epoch differs");
      List.iteri (fun index raw ->
        check (prefix ^ "codec_" ^ string_of_int index) target last current (Some raw) false true
          (Error "execution profile marker is invalid"))
        ["{}"; String.make 257 'x';
         Printf.sprintf "{\"epoch\":%d,\"profile\":\"%s\"}" target (String.make 64 'A');
         Printf.sprintf "{\"epoch\":%d,\"epoch\":%d,\"profile\":\"%s\"}"
           target target (String.make 64 'a')];
      check (prefix ^ "root") target last current (marker target profile) true false
        (Error "restored Irmin root does not match checkpoint")) [epoch; epoch + 1];
    check "old_binary" (epoch + 1) (number (epoch + 1)) (number (epoch + 2))
      (marker epoch profile) true true (Error "execution profile epoch differs");
    check "last_epoch" epoch (number (epoch - 1)) (number (epoch + 1))
      (marker epoch profile) true true (Error "execution profile last epoch differs");
    check "current_epoch" epoch (number epoch) (number (epoch + 2))
      (marker epoch profile) true true (Error "execution profile current epoch differs");
    check "structural_last" epoch (number (epoch - 1)) (number (epoch + 1))
      (marker epoch profile) false true (Error "execution profile last epoch differs");
    check "structural_current" epoch (number epoch) (number (epoch + 2))
      (marker epoch profile) false true (Error "execution profile current epoch differs");
    check "prior_marker" (epoch - 1) (number (epoch - 1)) (number epoch)
      (marker (epoch - 1) profile) false true (Error "execution profile marker is unexpected"))

let () =
  if not (Octra_bootstrap.State_sync.path_allowed "pvac/migration_state.json") then
    fail "migration state is excluded from state sync";
  test_certificate ();
  test_reference_format ();
  test_image_signature ();
  test_finalized_anchor ();
  test_manifest_shape ();
  test_hash32_encoder ();
  test_historical_anchor ();
  test_journal ();
  test_snapshot_roots ();
  test_chunks ();
  test_hash_slices ();
  test_execution_import ();
  test_restored_keys ();
  test_json_size ();
  test_large_manifest ();
  print_endline "status = pass test = state_sync_manifest"