(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax

type source =
  | Direct of {
      deployer : string;
      nonce : int;
    }
  | Spawn of {
      parent : string;
      caller : string;
      tx_hash : string;
      spawn_nonce : int;
      owner_mode : Circles.spawn_owner;
      payload_json : string;
    }

type compiled = { package : string; envelope : string; slots : bool }

type prepared = {
  circle_id : string;
  owner : string;
  code_raw : string;
  info : Circles.circle_info;
  compiled : compiled option;
}

let source_path address = ["circles"; address; "program"; "source_package"]
let receipt_path address = ["circles"; address; "program"; "source_receipt"]
let source_author_path address = ["circles"; address; "program"; "source_author"]

let receipt (info : Circles.circle_info) ~author package slots =
  let flag = if slots then "1" else "0" in
  flag ^ Circles.h256_hex "octra:circle_source_receipt"
    [info.circle_id; author; Int64.to_string info.version; info.code_hash;
     Circles.sha256_hex package; flag]

let write_source store (info : Circles.circle_info) image =
  let* () = Store_irmin.write store (source_path info.circle_id) image.package in
  let* () = Store_irmin.write store (source_author_path info.circle_id) info.owner in
  Store_irmin.write store (receipt_path info.circle_id) (receipt info ~author:info.owner image.package image.slots)

let source_slots ?snapshot store (info : Circles.circle_info) =
  let* source = Store_irmin.read ?snapshot store (source_path info.circle_id) in
  let* mark = Store_irmin.read ?snapshot store (receipt_path info.circle_id) in
  let* author = Store_irmin.read ?snapshot store (source_author_path info.circle_id) in
  Lwt.return (match source, mark, author with
    | None, None, None -> Ok None
    | Some package, Some tag, Some author when String.length tag = 65 ->
      let slots = tag.[0] = '1' in
      if String.equal tag (receipt info ~author package slots) then Ok (Some slots)
      else Error "stored Circle source receipt differs"
    | _ -> Error "stored Circle source receipt missing or malformed")

let compiled_image proof package =
  match proof with
  | Some image when String.equal image.package package -> Ok image
  | _ -> Error ("circle_program_invalid", "verified Circle source package required")

let spawn_payload_json_cap = 2 * 1024 * 1024

let owner_of_source = function
  | Direct { deployer; _ } ->
    deployer
  | Spawn { parent; caller; owner_mode; _ } ->
    begin
      match owner_mode with
      | Circles.Spawn_owner_caller -> caller
      | Circles.Spawn_owner_parent -> parent
    end

let circle_id_of_source source (payload : Circles.deploy_payload) =
  match source with
  | Direct { deployer; nonce } ->
    Circles.circle_id_of_deploy ~deployer ~nonce payload
  | Spawn { parent; caller; tx_hash; spawn_nonce; owner_mode; payload_json } ->
    Circles.circle_id_of_spawn
      ~parent
      ~caller
      ~tx_hash
      ~spawn_nonce
      ~owner_mode
      ~payload_json

let decode_payload_json ?check ?(resource_errors = false) payload_json =
  let strict = resource_errors || Option.is_some check in
  try
    Chaos.fail_at_phase "circle_payload";
    let json = if strict then Json_tree.read_plain payload_json
      else Yojson.Safe.from_string payload_json in
    let ( let* ) = Result.bind in
    let* () = match check with
      | None -> Ok ()
      | Some inspect -> Result.map_error (fun reason -> "unsupported_operation", reason) (inspect json) in
    match Circles.deploy_payload_of_yojson json with
    | Ok payload -> Ok payload
    | Error e -> Error ("malformed_transaction", e)
  with
  | error when strict && Exec_resource.local_failure error -> raise (Exec_resource.typed_failure error)
  | _ ->
    Error ("malformed_transaction", "circle deploy payload is invalid")

let decode_spawn_payload_json ?check ?(resource_errors = false) payload_json =
  if String.length payload_json > spawn_payload_json_cap then
    Error ("malformed_transaction", "circle spawn payload exceeds max size")
  else
    decode_payload_json ?check ~resource_errors payload_json

let prepare ?(resource_errors = false) source (payload : Circles.deploy_payload) =
  try
    Chaos.fail_at_phase "circle_prepare";
    let code_raw =
      match payload.Circles.code_b64 with
      | Some code_b64 -> Base64.decode_exn code_b64
      | None -> ""
    in
    let code_size = Int64.of_int (String.length code_raw) in
    match Circles.validate_limits payload.limits with
    | Error reason -> Error ("circle_limits_invalid", reason)
    | Ok () ->
      if Int64.compare code_size payload.limits.max_wasm_bytes > 0 then
        Error ("circle_code_too_large", "circle code exceeds declared max_wasm_bytes")
      else if
        payload.resource_mode = Circles.Sealed_read
        && payload.browser_mode <> Circles.Native_sealed
      then
        Error ("circle_mode_invalid", "sealed_read circles require native_sealed browser mode")
      else
        let circle_id = circle_id_of_source source payload in
        let owner = owner_of_source source in
        let info = {
          Circles.circle_id;
          runtime = payload.runtime;
          version = 1L;
          owner;
          code_hash =
            if String.length code_raw = 0 then Circles.zero_hash_hex
            else Circles.sha256_hex code_raw;
          stable_root = Circles.zero_hash_hex;
          assets_root = Circles.zero_hash_hex;
          privacy_class = payload.privacy_class;
          browser_mode = payload.browser_mode;
          resource_mode = payload.resource_mode;
          policy_hash = payload.policy_hash;
          members_root = payload.members_root;
          export_policy = payload.export_policy;
          limits = payload.limits;
        } in
        Ok { circle_id; owner; code_raw; info; compiled = None }
  with
  | error when resource_errors && Exec_resource.local_failure error -> raise (Exec_resource.typed_failure error)
  | _ ->
    Error ("malformed_transaction", "circle deploy input is invalid")

let validate_runtime
    ?(resource_errors = false)
    ?(execution_profile=Circle_wasm_host.Standard)
    ?(float_mode=Rule_graph.Prior)
    ?(inspect_mode = Rule_graph.Prior)
    ~table_mode
    (payload : Circles.deploy_payload) =
  match payload.Circles.runtime with
  | Circles.Octb ->
    Lwt.return (Ok ())
  | Circles.Wasm ->
    begin
      match payload.code_b64 with
      | None ->
        Lwt.return
          (Error
             ("circle_program_missing", "wasm_v1 circles require program code"))
      | Some code_b64 ->
        let* validate_result =
          Circle_wasm_host.describe ~execution_profile ~float_mode ~inspect_mode ~table_mode code_b64 in
        begin
          match validate_result with
          | Ok descriptor ->
            begin
              match
                Circle_wasm_public_read.declarations_of_manifest
                  descriptor.Circle_wasm_host.manifest
              with
              | Ok _ -> Lwt.return (Ok ())
              | Error e -> Lwt.return (Error ("circle_runtime_invalid", e))
            end
          | Error (Circle_wasm_host.Unavailable _) when resource_errors ->
            Lwt.fail (Exec_resource.Unavailable Host)
          | Error e ->
            Lwt.return
              (Error
                 ("circle_runtime_invalid", Circle_wasm_host.error_message e))
        end
    end

let check_available
    ?compiled
    ?(resource_errors = false)
    ?(execution_profile=Circle_wasm_host.Standard)
    ?(float_mode=Rule_graph.Prior)
    ?(inspect_mode = Rule_graph.Prior)
    ~table_mode
    store
    source
    (payload : Circles.deploy_payload) =
  let prepared =
    match payload.runtime, payload.code_b64, source with
    | Circles.Octb, Some package, _ ->
      Result.bind (compiled_image compiled package) (fun verified ->
        let image = {payload with code_b64 = Some (Base64.encode_exn verified.envelope)} in
        Result.map (fun p ->
          let circle_id = circle_id_of_source source payload in
          {p with circle_id; info = {p.info with circle_id}; compiled = Some verified})
          (prepare ~resource_errors source image))
    | _ -> prepare ~resource_errors source payload in
  match prepared with
  | Error e ->
    Lwt.return (Error e)
  | Ok prepared ->
    let* exists = Store_irmin.circle_exists store prepared.circle_id in
    if exists then
      Lwt.return (Error ("circle_exists", "circle already exists"))
    else
      let* runtime_ok = validate_runtime ~resource_errors ~execution_profile
        ~float_mode ~inspect_mode ~table_mode payload in
      begin
        match runtime_ok with
        | Error e -> Lwt.return (Error e)
        | Ok () -> Lwt.return (Ok prepared)
      end

let save_origin store source circle_id =
  match source with
  | Direct _ ->
    Lwt.return_unit
  | Spawn { parent; caller; tx_hash; spawn_nonce; owner_mode; _ } ->
    let root = ["circles"; circle_id; "origin"] in
    let* () = Store_irmin.write store (root @ ["kind"]) "spawn" in
    let* () = Store_irmin.write store (root @ ["parent"]) parent in
    let* () = Store_irmin.write store (root @ ["caller"]) caller in
    let* () = Store_irmin.write store (root @ ["tx_hash"]) tx_hash in
    let* () = Store_irmin.write store (root @ ["spawn_nonce"]) (string_of_int spawn_nonce) in
    Store_irmin.write store (root @ ["owner_mode"]) (Circles.string_of_spawn_owner owner_mode)

let allow_calls store (info : Circles.circle_info) =
  Store_irmin.write store ["circles"; info.circle_id; "call_code"] info.code_hash

let calls_enabled ?snapshot store (info : Circles.circle_info) =
  let* code = Store_irmin.read ?snapshot store ["circles"; info.circle_id; "call_code"] in
  Lwt.return (code = Some info.code_hash)

let write_prepared ?(calls = false) store source prepared (payload : Circles.deploy_payload) =
  let valid = match prepared.info.runtime, payload.runtime, payload.code_b64, prepared.compiled with
    | Circles.Octb, Circles.Octb, Some package, Some image ->
      String.equal package image.package && String.equal prepared.code_raw image.envelope
    | Circles.Octb, Circles.Octb, None, None -> prepared.code_raw = ""
    | Circles.Wasm, Circles.Wasm, _, None -> true
    | _ -> false in
  if not valid then Lwt.return_error ("circle_program_invalid", "verified Circle image required")
  else
  let* () = Store_irmin.deploy_circle store prepared.info in
  let* () =
    match payload.Circles.code_b64, prepared.compiled with
    | Some _, Some image ->
      let* () = Store_irmin.save_circle_program_code_b64 store prepared.circle_id
          (Base64.encode_exn prepared.code_raw) in
      write_source store prepared.info image
    | Some code_b64, None -> Store_irmin.save_circle_program_code_b64 store prepared.circle_id code_b64
    | None, _ -> Lwt.return_unit
  in
  let* () = Store_irmin.set_circle_asset_usage_bytes store prepared.circle_id 0L in
  let* () = save_origin store source prepared.circle_id in
  let* () = if calls then allow_calls store prepared.info else Lwt.return_unit in
  Lwt.return (Ok prepared.circle_id)

let apply
    ?(execution_profile=Circle_wasm_host.Standard)
    ?(float_mode=Rule_graph.Prior)
    ?(inspect_mode = Rule_graph.Prior)
    ~table_mode
    store
    source
    (payload : Circles.deploy_payload) =
  let* checked = check_available ~execution_profile ~float_mode ~inspect_mode ~table_mode store source payload in
  match checked with
  | Error e ->
    Lwt.return (Error e)
  | Ok prepared ->
    write_prepared store source prepared payload