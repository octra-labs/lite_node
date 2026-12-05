(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax

module Manifest = Octra_bootstrap.State_sync_manifest
module Client = Octra_bootstrap.State_sync_client
module Source = Octra_bootstrap.State_sync_source
module Sync = Octra_bootstrap.State_sync
module Http = Octra_node_runtime.State_sync_http

let expect reason value = if not value then failwith reason

let entries set = List.map (fun (v : Octra_consensus.C_types.validator_info) ->
  v.address ^ ":" ^ v.pubkey) set.Octra_consensus.C_types.validators |> String.concat ","

let check_source ~trust ~voters ~issuers ~wallet ~accepted dir (cert : Manifest.certificate) =
  let module A = Octra_node_runtime.Snapshot_authority in
  let module P = Octra_node_runtime.Sync_publish in
  let chain_id = trust.Octra_node_runtime.Sync_cert.chain in
  let get = function Ok value -> value | Error reason -> failwith reason in
  let source = A.create ~chain:chain_id ~rules:trust.rules (Some trust) |> get in
  expect "missing mainnet release accepted" (Result.is_error (A.create ~chain:chain_id ~rules:trust.rules None));
  expect "missing local table accepted" (Result.is_error (A.create ~chain:chain_id ~rules:None (Some trust)));
  let authority = A.certificate source in
  let args = ["OCTRA_STATE_SYNC_ENABLE", "1"; "OCTRA_VALIDATORS", entries issuers;
    "OCTRA_STATE_SYNC_EXPORTERS", entries issuers; "OCTRA_CONSENSUS_CONFIG_HASH", cert.checkpoint.config_hash;
    "OCTRA_STATE_SYNC_CERT", Sync.snapshot_certificate_path (Sync.snapshot_dir dir cert.manifest.snapshot_id)] in
  let saved = List.map (fun (k, _) -> k, Option.value ~default:"" (Sys.getenv_opt k)) args in
  let apply values = List.iter (fun (k, v) -> Unix.putenv k v) values in
  let read task =
    let response, body = Lwt_main.run task in
    Cohttp.Response.status response, Lwt_main.run (Cohttp_lwt.Body.to_string body) in
  let field key body = Yojson.Safe.Util.member key (Yojson.Safe.from_string body) in
  let why body = Yojson.Safe.Util.member "reason" (field "error" body) in
  Fun.protect ~finally:(fun () -> apply saved) (fun () ->
    apply args;
    expect "snapshot source weights differ" (Manifest.set_hash (get (A.validators source)) = Manifest.set_hash voters);
    expect "snapshot writer decision differs" (Result.is_ok (P.exporter_wallet ~force:true (get (A.exporters source)) wallet) = accepted);
    let current_epoch = ref (Int64.to_int cert.checkpoint.epoch + 1) in
    let status, manifest = read (Http.handle_manifest ~authority ~data_dir:dir ~chain_id ~current_epoch) in
    let head_status, head = read (Http.handle_head ~authority ~data_dir:dir ~chain_id ~current_epoch) in
    let file = List.find (fun (f : Manifest.file) -> f.path = "state_root") cert.manifest.files in
    let part = List.hd file.chunks in
    let query = ["snapshot", [cert.manifest.snapshot_id]; "path", [file.path]; "index", ["0"]; "sha256", [part.sha256]] in
    let code, chunk = read (Http.handle_chunk ~authority ~data_dir:dir ~chain_id query) in
    expect "snapshot head HTTP status differs" (head_status = `OK);
    if accepted then begin
      expect "assigned manifest differs" (status = `OK && Manifest.parse_certificate_string manifest = Ok cert);
      expect "assigned head differs" (field "snapshot_status" head = `String "ready");
      expect "assigned archive differs" (code = `OK && chunk = cert.checkpoint.state_root)
    end else begin
      let reason = `String "signature belongs to an unknown signer" in
      expect "other manifest signer accepted" (status = `Service_unavailable && why manifest = reason);
      expect "other head signer accepted" (field "snapshot_status" head = `String "missing");
      expect "other archive signer accepted" (code = `Not_found && why chunk = reason)
    end)

type origin = Historical of string * string | Release of Octra_node_runtime.Sync_cert.trust

let download origin ?operator ?trusted_exporters publisher target (certificate : Manifest.certificate) signers exporters =
  let module A = Octra_node_runtime.Snapshot_authority in
  let chain_id, config_hash, rules, opening = match origin with
    | Historical (chain, config) -> chain, config, None, None
    | Release trust -> trust.chain, trust.config, trust.rules, Some trust in
  let source = A.create ~chain:chain_id ~rules opening |> Result.fold ~ok:Fun.id ~error:failwith in
  let authority = A.certificate source in
  let socket = Lwt_unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  let* () = Lwt_unix.bind socket (Unix.ADDR_INET (Unix.inet_addr_loopback, 0)) in
  Lwt_unix.listen socket 8;
  let port = match Lwt_unix.getsockname socket with
    | Unix.ADDR_INET (_, port) -> port
    | _ -> failwith "snapshot listener differs" in
  let checkpoint = certificate.Manifest.checkpoint in
  let settings = [
    "OCTRA_STATE_SYNC_ENABLE", "1";
    "OCTRA_STATE_SYNC_CERT", Sync.snapshot_certificate_path
      (Sync.snapshot_dir publisher certificate.manifest.snapshot_id);
    "OCTRA_STATE_SYNC_EXPORTERS", entries exporters;
    "OCTRA_VALIDATORS", entries signers;
    "OCTRA_CONSENSUS_CONFIG_HASH", Digestif.SHA256.(digest_string "operator snapshot" |> to_hex);
  ] in
  let prior = List.map (fun (name, _) -> name, Sys.getenv_opt name) settings in
  let old_chain = !Client.chain_id and old_config = !Client.config_hash in
  let old_epoch = !Client.min_epoch in
  List.iter (fun (name, value) -> Unix.putenv name value) settings;
  Client.chain_id := chain_id;
  Client.config_hash := config_hash;
  Client.min_epoch := checkpoint.epoch;
  let requests = ref 0 in
  let corrupt = ref true in
  let callback _ request _ =
    let uri = Cohttp.Request.uri request in
    match Uri.path uri with
    | "/state-sync/manifest" ->
      Http.handle_manifest ~authority ~data_dir:publisher ~chain_id ~current_epoch:(ref (Int64.to_int checkpoint.epoch))
    | "/state-sync/chunk" ->
      incr requests;
      let* response, body = Http.handle_chunk ~authority ~data_dir:publisher ~chain_id (Uri.query uri) in
      if not !corrupt then Lwt.return (response, body)
      else
        let* payload = Cohttp_lwt.Body.to_string body in
        expect "test chunk body is empty" (payload <> "");
        let altered = Bytes.of_string payload in
        Bytes.set altered 0 (Char.chr (Char.code (Bytes.get altered 0) lxor 1));
        Lwt.return (response, Cohttp_lwt.Body.of_string (Bytes.to_string altered))
    | _ -> Cohttp_lwt_unix.Server.respond_string ~status:`Not_found ~body:"" ()
  in
  let server = Cohttp_lwt_unix.Server.create ~mode:(`TCP (`Socket socket))
    (Cohttp_lwt_unix.Server.make ~callback ()) in
  Lwt.finalize (fun () ->
    let* () = match origin with
      | Release _ -> Lwt.return_unit
      | Historical _ ->
        let* response, body = Http.handle_manifest ~authority ~data_dir:publisher ~chain_id
          ~current_epoch:(ref (Int64.to_int checkpoint.epoch + 1)) in
        let* raw = Cohttp_lwt.Body.to_string body in
        let reason = Yojson.Safe.Util.(Yojson.Safe.from_string raw |> member "error" |> member "reason") in
        expect "historical snapshot ignored local config" (Cohttp.Response.status response = `Service_unavailable
          && reason = `String "state sync certificate config mismatch");
        Unix.putenv "OCTRA_CONSENSUS_CONFIG_HASH" config_hash;
        Lwt.return_unit in
    let url = Printf.sprintf "http://127.0.0.1:%d" port in
    let trusted = Option.value trusted_exporters ~default:exporters in
    match operator with
    | Some (script, binary, node, lib) ->
      corrupt := false;
      let args = [|"python3"; "-B"; script; lib; binary; node; target; url; chain_id; config_hash;
        entries signers; entries trusted; Int64.to_string checkpoint.epoch; checkpoint.state_root;
        Int64.to_string checkpoint.txid_hi|] in
      let* () = Lwt_process.with_process_full ("python3", args) (fun child ->
        let* () = Lwt_io.close child#stdin in
        let* output, errors = Lwt.both (Lwt_io.read child#stdout) (Lwt_io.read child#stderr) in
        let+ status = child#status in
        match status with
        | Unix.WEXITED 0 -> ()
        | Unix.WEXITED 1 -> failwith errors
        | _ -> failwith ("installer interrupted: " ^ output ^ errors)) in
      let dir = Filename.concat target "data/.state_sync" in
      let saved = Manifest.load_certificate (Filename.concat dir "certificate.json") |> Result.fold ~ok:Fun.id ~error:failwith in
      expect "installed proof differs" (saved = certificate && !requests >= certificate.manifest.chunk_count);
      let marker = Yojson.Safe.from_file (Filename.concat dir "snapshot_verified.json") in
      let field name = Yojson.Safe.Util.member name marker in
      expect "installed marker differs" (field "manifest_hash" = `String certificate.manifest_hash
        && field "state_root" = `String checkpoint.state_root && field "voting" = `Bool false);
      Lwt.return_unit
    | None ->
      let source = Source.create ~allow_private_http:false url |> Result.fold ~ok:Fun.id ~error:failwith in
      let keys set = String.split_on_char ',' (entries set) in
      let release = lazy (Option.to_result ~none:"snapshot release missing" opening) in
      let inputs = Octra_node_runtime.Snapshot_inputs.select release Sys.getenv_opt
        ~chain:chain_id ~config:config_hash ~validators:(keys signers) ~exporters:(keys trusted)
        |> Result.fold ~ok:Fun.id ~error:failwith in
      let* source, fetched = Client.fetch_manifest ?rules:inputs.rules inputs.validators inputs.exporters source in
      expect "fetched certificate differs" (fetched = certificate);
      let file = List.find (fun (file : Manifest.file) -> file.path = "ledger.dat")
        fetched.manifest.files in
      let task = Client.{ file; partial = ""; chunk = List.hd file.chunks } in
      let* rejected = Lwt.catch
        (fun () -> let* _ = Client.fetch_chunk source fetched task in Lwt.return_false)
        (function
          | Failure reason when reason = "chunk hash mismatch" -> Lwt.return_true
          | exn -> Lwt.fail exn) in
      expect "corrupt snapshot chunk accepted" rejected;
      corrupt := false;
      let* () = Client.run_sync ?rules:inputs.rules ?execution_profile:inputs.profile ?migration:inputs.migration fetched [source] target in
      expect "snapshot did not download all chunks"
        (!requests >= fetched.manifest.chunk_count);
      expect "snapshot verification marker absent"
        (Sys.file_exists (Filename.concat target "snapshot_verified.json"));
      Lwt.return_unit)
    (fun () ->
      Lwt.cancel server;
      Client.chain_id := old_chain;
      Client.config_hash := old_config;
      Client.min_epoch := old_epoch;
      List.iter (fun (name, value) ->
        Unix.putenv name (Option.value ~default:"" value)) prior;
      Lwt.return_unit)