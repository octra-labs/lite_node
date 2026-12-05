(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Exit_case
open Lwt.Syntax

module Service = Exit_service
module Checkpoint = Octra_bootstrap.State_sync_checkpoint
module Manifest = Octra_bootstrap.State_sync_manifest
module Capture = Octra_bootstrap.Sync_capture
module Anchor = Octra_bootstrap.Sync_anchor
module Verify = Octra_bootstrap.State_sync_verify
module Sync = Octra_bootstrap.State_sync
module Roots = Octra_bootstrap.Root_win
module Head = Octra_core.Head_manifest

let hash value = Digestif.SHA256.(digest_string value |> to_hex)

let config_hash = hash "exit snapshot config"

let local_file path =
  if Sys.file_exists path then
    Some (In_channel.with_open_bin path In_channel.input_all, (Unix.stat path).st_perm)
  else None

let wallet (key : key) = Octra_core.Crypto.Wallet.{
  priv = Base64.encode_exn key.secret;
  pub = Base64.encode_exn key.public;
  address = key.address;
}

let validator_set =
  List.map (fun (key : key) -> C.{ address = key.address; pubkey = key.public })
    peers
  |> C.make_validator_set

let finalize ~epoch ~root ~txid prior =
  let parent_commit = Option.map (fun value -> C.{
    certificate = C.certificate_of_finalize value; validator_set;
  }) prior in
  let header = C.{
    proto_version = proto_version_current; chain_id; epoch_id = Int64.of_int epoch;
    prev_state_root = Option.fold ~none:(root_bytes (hash "snapshot start"))
      ~some:(fun value -> value.C.header.proposed_state_root) prior;
    tx_list_hash = H.tx_list_hash []; receipt_root = H.receipt_root [];
    proposed_state_root = root_bytes root;
    parent_commit_hash = H.parent_commit_hash_opt parent_commit;
    creator_addr = (List.hd peers).address; txid_hi = txid;
    ts = float_of_int epoch *. 10.;
  } in
  let proposal_id = H.proposal_id header in
  let precommits = List.map (fun (key : key) ->
    let vote = C.{
      chain_id; epoch_id = header.epoch_id; round = 0; vote_type = Precommit;
      proposal_id; validator = key.address; signature = String.make 64 '\000';
    } in
    { vote with signature = H.sign_ed25519 ~priv_raw:key.secret
        ~msg:(H.vote_sign_bytes vote) }) peers in
  C.{ chain_id; epoch_id = header.epoch_id; commit_round = 0; header;
      proposal_id; precommits; parent_commit }

let capture (node : Service.t) publisher =
  let* selected = S.capture_read_snapshot node.store in
  let selected = get "snapshot source" selected in
  expect "snapshot selected ledger differs" (selected.state_root = node.view.root);
  let index = hash "exit snapshot index" in
  let index_root = hash "exit snapshot index root" in
  let root = Octra_core.Epoch_index_commitment.folded_state_root
    ~ledger_state_root:selected.state_root ~epoch_index_root:index_root in
  let txid = Int64.of_int node.view.account.nonce in
  let history = List.init (Roots.width + 1) (fun offset ->
    node.head - Roots.width + offset)
    |> List.fold_left (fun history epoch ->
      let prior = match history with [] -> None | head :: _ -> Some head in
      let epoch_root = if epoch = node.head then root else hash (string_of_int epoch) in
      finalize ~epoch ~root:epoch_root ~txid prior :: history) [] in
  let final = List.hd history in
  let roots = List.tl history in
  ignore (Roots.verify ~anchor:final roots |> get "snapshot root chain");
  let signers = Anchor.encoded_validator_set validator_set |> get "snapshot signer encoding" in
  let head = Head.{
    schema_version = Head.schema_version; generation = node.head; epoch_id = node.head;
    state_root = root; ledger_state_root = Some selected.state_root;
    irmin_commit = Some selected.commit_hash; txid_hi = txid;
    txlog_seg = Some 0; txlog_off = Some Octra_core.Txlog.header_size;
    epochlog_off = Some Octra_core.Epochlog.header_size;
    commit_id = "exit-snapshot"; ts = float_of_int node.head *. 10.;
    quorum_cert_hash = None; epoch_index_hash = Some index;
    epoch_index_root = Some index_root;
  } in
  let now = Int64.of_float (Unix.gettimeofday ()) in
  let checkpoint = Checkpoint.of_head ~chain_id ~config_hash
    ~validator_set_hash:(Manifest.set_hash validator_set)
    ~created_at:(Int64.pred now) ~valid_until:(Int64.add now 3600L) head in
  let id = Checkpoint.hash checkpoint |> get "snapshot checkpoint" in
  let target = Sync.snapshot_dir publisher id in
  let* built = Capture.build
    Capture.{ data_dir = node.data_dir; head; store = node.store; roots } ~target in
  ignore (get "snapshot capture" built);
  let draft = Manifest.build ~checkpoint ~source_dir:target
    ~chunk_size:Manifest.chunk_size_min |> get "snapshot manifest" in
  let certificate = Manifest.{
    checkpoint; checkpoint_hash = draft.checkpoint_hash;
    authority = Finalized (Anchor.make ~steps:[] ~finalize:final ~validator_set
      |> Anchor.encode);
    manifest = draft.manifest; manifest_hash = draft.manifest_hash;
    exporter_signatures = [Manifest.make_exporter_signature
      ~wallet:(wallet (List.hd peers)) draft.manifest |> get "snapshot signature"];
  } in
  ignore (Manifest.verify_reference_certificate ~validator_set:signers
    ~exporter_set:signers certificate |> get "snapshot certificate");
  let invalid = { certificate with exporter_signatures =
    List.map (fun signature -> { signature with Checkpoint.signature =
      Base64.encode_exn (String.make 64 '\000') }) certificate.exporter_signatures }
  in
  expect "invalid snapshot signature accepted"
    (Manifest.verify_reference_certificate ~validator_set:signers
      ~exporter_set:signers invalid = Error "invalid checkpoint signature");
  expect "private identity entered snapshot"
    (not (List.exists (fun (file : Manifest.file) ->
      String.split_on_char '/' file.path
      |> List.exists (fun part -> List.mem part
        [".keys"; "validator-control"; "wallet.json"; "node.env"; "enrollment.json"]))
      draft.manifest.files));
  Manifest.write_json (Sync.snapshot_certificate_path target)
    (Manifest.certificate_json certificate);
  Lwt.return (certificate, signers)

let check_roots data certificate =
  let history = Service.History.open_chaindata (Filename.concat data "chaindata") in
  let floor = Fun.protect ~finally:(fun () -> Service.History.close history)
    (fun () -> get "restored floor" (Service.History.history_floor history)) in
  expect "restored floor is missing" (Option.is_some floor);
  let checkpoint = certificate.Manifest.checkpoint in
  let height = Int64.to_int checkpoint.epoch in
  let expected = List.init (1 + min height 64) (fun distance ->
    let epoch = height - distance in
    epoch, if distance = 0 then checkpoint.state_root else hash (string_of_int epoch)) in
  expect "restored window differs" (Verify.startup_roots ~rules:None ~data_dir:data ~floor = Ok expected);
  expect "installed window differs" (Verify.checkpoint_roots certificate data = Ok expected);
  Test_workspace.with_dir "restored-roots" (fun directory ->
    let start () = Verify.startup_roots ~rules:None ~data_dir:directory ~floor in
    expect "full history requires a snapshot"
      (Verify.startup_roots ~rules:None ~data_dir:directory ~floor:None = Ok []);
    Manifest.write_json (Sync.anchor_path directory) (Manifest.certificate_json certificate);
    expect "missing window accepted" (Result.is_error (start ()));
    let file = Filename.concat directory Roots.name in
    let values = get "installed certificates" (Roots.read (Filename.concat data Roots.name)) in
    let count = List.length values - 1 in
    let prefix = List.filteri (fun i _ -> i < count) values in
    let anchor = get "checkpoint anchor" (Anchor.decode (Option.get (Manifest.finality certificate))) in
    expect "short prefix is not an authenticated chain"
      (Result.is_ok (Roots.verify ~anchor:(Anchor.finality anchor) prefix));
    let write items = Out_channel.with_open_bin file (fun channel ->
      output_string channel (Roots.encode items)) in
    write prefix;
    let short = Error "ready root window length differs" in
    expect "short window installed" (Verify.checkpoint_roots certificate directory = short);
    expect "short window accepted on restart" (start () = short);
    write values;
    expect "restart accepted absent floor"
      (Result.is_error (Verify.startup_roots ~rules:None ~data_dir:directory ~floor:None));
    expect "complete window rejected on restart" (start () = Ok expected))

let restore (node : Service.t) =
  let* () = Service.stop_duty node in
  let before = node.view in
  let control = Filename.concat node.data_dir "validator-control" in
  let private_paths = ["wallet.json"; "node.env"; "enrollment.json"] @
    (Sys.readdir control |> Array.to_list
      |> List.filter (fun name -> Filename.check_suffix name ".json")
      |> List.map (Filename.concat "validator-control")) in
  let identity = List.map (fun relative ->
    let path = Filename.concat node.data_dir relative in
    path, local_file path) private_paths in
  let publisher = node.database ^ ".snapshot" in
  let target = node.database ^ ".download" in
  let* certificate, signers = capture node publisher in
  let origin = Snapshot_transfer.Historical (chain_id, config_hash) in
  let* () = Snapshot_transfer.download origin publisher target certificate signers signers in
  let data = Filename.concat target "data" in
  check_roots data certificate;
  let database = Filename.concat data "irmin_store" in
  let* store = S.open_store ~readonly:true database in
  let* () = Lwt.finalize (fun () ->
    let ledger = L.create store in
    let* restored = view_lwt store ledger in
    expect "snapshot changed exited account or escrow" (restored = before);
    Lwt.return_unit) (fun () -> S.close store) in
  let* () = S.close node.store in
  Service.History.close node.history;
  Unix.rename node.database (node.database ^ ".before");
  Unix.rename database node.database;
  Unix.rename (node.database ^ ".history") (node.database ^ ".history.before");
  Unix.rename (Filename.concat data "chaindata") (node.database ^ ".history");
  let* store = S.open_store node.database in
  node.store <- store;
  node.ledger <- L.create store;
  node.history <- Service.History.open_chaindata (node.database ^ ".history");
  node.control <- Service.Control.create ~data_dir:node.data_dir;
  node.duty <- Some (Service.actor node);
  List.iter (fun (path, prior) ->
    expect "snapshot changed local identity or signed intent"
      (local_file path = prior)) identity;
  let* restored = view_lwt node.store node.ledger in
  expect "installed snapshot changed account" (restored = before);
  List.iter (fun tx ->
    expect "snapshot retained a pruned transaction receipt"
      (Service.History.get_tx_by_hash node.history (T.hash tx) = None)
  ) node.submitted;
  Printf.printf "status = pass test = exit_snapshot epoch = %d chunks = %d\n%!"
    node.head certificate.manifest.chunk_count;
  Lwt.return_unit