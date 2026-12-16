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

let local_file path =
  if Sys.file_exists path then
    Some (In_channel.with_open_bin path In_channel.input_all, (Unix.stat path).st_perm)
  else None

let wallet (key : key) = Octra_core.Crypto.Wallet.{
  priv = Base64.encode_exn key.secret;
  pub = Base64.encode_exn key.public;
  address = key.address;
}

let capture ~data_dir store publisher (trust : Octra_node_runtime.Sync_cert.trust) =
  let* selected = S.capture_read_snapshot store in
  let selected = get "snapshot source" selected in
  let history = !(Exit_series.rows) in
  let row = List.hd history in
  let final = row.final in
  let roots = List.tl history |> List.map (fun (p : Exit_series.row) -> p.final) in
  expect "exit snapshot needs its complete window" (List.length roots = Roots.width);
  let config_hash = trust.config and validator_set = voters in
  let signers = Anchor.encoded_validator_set voters |> get "snapshot signers" in
  expect "snapshot voters differ from opening" (Manifest.set_hash signers = Manifest.set_hash trust.validators);
  let epoch = Int64.to_int selected.epoch_id in
  expect "selected exit ledger differs" (final.epoch_id = selected.epoch_id && row.ledger = selected.state_root);
  let root = Octra_consensus.Finality_log.hex final.header.proposed_state_root in
  let head = Head.{
    schema_version = Head.schema_version; generation = epoch; epoch_id = epoch;
    state_root = root; ledger_state_root = Some selected.state_root;
    irmin_commit = Some selected.commit_hash; txid_hi = final.header.txid_hi;
    txlog_seg = Some 0; txlog_off = Some Octra_core.Txlog.header_size;
    epochlog_off = Some Octra_core.Epochlog.header_size;
    commit_id = "exit-snapshot"; ts = final.header.ts;
    quorum_cert_hash = None; epoch_index_hash = Some row.index;
    epoch_index_root = Some row.index_root;
  } in
  let now = Int64.of_float (Unix.gettimeofday ()) in
  let checkpoint = Checkpoint.of_head ~chain_id ~config_hash
    ~validator_set_hash:(Manifest.set_hash validator_set)
    ~created_at:(Int64.pred now) ~valid_until:(Int64.add now 3600L) head in
  let id = Checkpoint.hash checkpoint |> get "snapshot checkpoint" in
  let target = Sync.snapshot_dir publisher id in
  let* built = Capture.build
    Capture.{ data_dir; head; store; roots } ~target in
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
  let verify = Manifest.verify_reference_certificate ?rules:trust.rules ~validator_set:signers ~exporter_set:trust.exporters in
  ignore (verify certificate |> get "snapshot certificate");
  let invalid = { certificate with exporter_signatures =
    List.map (fun signature -> { signature with Checkpoint.signature =
      Base64.encode_exn (String.make 64 '\000') }) certificate.exporter_signatures }
  in
  expect "invalid snapshot signature accepted"
    (verify invalid = Error "invalid checkpoint signature");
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
  let expected = List.map (fun (row : Exit_series.row) -> Int64.to_int row.final.epoch_id,
    Octra_consensus.Finality_log.hex row.final.header.proposed_state_root) !(Exit_series.rows) in
  expect "exit root window is incomplete" (List.hd expected = (height, checkpoint.state_root) && List.length expected = Roots.width + 1);
  expect "restored window differs" (Verify.startup_roots ~rules:(Some rules) ~data_dir:data ~floor = Ok expected);
  expect "installed window differs" (Verify.checkpoint_roots ~rules certificate data = Ok expected);
  Test_workspace.with_dir "restored-roots" (fun directory ->
    let start () = Verify.startup_roots ~rules:(Some rules) ~data_dir:directory ~floor in
    expect "full history requires a snapshot"
      (Verify.startup_roots ~rules:(Some rules) ~data_dir:directory ~floor:None = Ok []);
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
    expect "short window installed" (Verify.checkpoint_roots ~rules certificate directory = short);
    expect "short window accepted on restart" (start () = short);
    write values;
    expect "restart accepted absent floor"
      (Result.is_error (Verify.startup_roots ~rules:(Some rules) ~data_dir:directory ~floor:None));
    expect "complete window rejected on restart" (start () = Ok expected))

let restore (node : Service.t) =
  let module N = Octra_node_runtime in
  let chain = N.Opening_release.chain in
  let trust = N.Opening_release.for_chain ~chain_id:chain |> get "snapshot opening" in
  let select config = N.Snapshot_inputs.select N.Opening_release.assigned Sys.getenv_opt
    ~chain ~config ~validators:[] ~exporters:[] in
  ignore (select trust.config |> get "assigned snapshot inputs");
  expect "other snapshot config accepted" (select (hash "other config") = Error "snapshot release differs");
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
  let* certificate, signers = capture ~data_dir:node.data_dir node.store publisher trust in
  let members set = String.split_on_char ',' (Snapshot_transfer.entries set) in
  let config = certificate.Manifest.checkpoint.config_hash in
  let accepted = Manifest.verify_reference_certificate ?rules:trust.rules
    ~validator_set:trust.validators ~exporter_set:trust.exporters certificate in
  let check = N.Snapshot_inputs.select N.Opening_release.assigned Sys.getenv_opt
    ~chain ~config ~validators:(members signers) ~exporters:(members trust.exporters) in
  Printf.printf "event = exit_snapshot_source height = %Ld chain = %s config = %s voters = %s opening_chain = %s opening_config = %s opening_voters = %s inputs = %s proof = %s\n%!"
    certificate.checkpoint.epoch certificate.checkpoint.chain_id config
    (Manifest.set_hash signers) chain trust.config (Manifest.set_hash trust.validators)
    (match check with Ok _ -> "accepted" | Error why -> why)
    (match accepted with Ok _ -> "accepted" | Error why -> why);
  ignore (check |> get "exit snapshot inputs");
  ignore (accepted |> get "exit snapshot proof");
  let* () = Snapshot_transfer.download (Release trust) publisher target certificate signers trust.exporters in
  let data = Filename.concat target "data" in
  check_roots data certificate;
  let database = Filename.concat data "irmin_store" in
  let* store = S.open_store ~readonly:true database in
  let* () = Lwt.finalize (fun () ->
    let ledger = read_ledger store in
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
  node.ledger <- read_ledger store;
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