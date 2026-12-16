(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax

type export_info = {
  name : string;
  kind : string;
}

type descriptor = {
  exports : export_info list;
  manifest : Yojson.Safe.t option;
}

type execution_profile =
  | Standard
  | Manifest
  | Compute

type wasm_event = {
  topic : string;
  data : string;
}

type spawn = {
  circle_id : string;
  owner_mode : Circles.spawn_owner;
  spawn_nonce : int;
  payload_json : string;
}

type asset_put = {
  circle_id : string;
  path : string;
  content_type : string;
  encoding : string option;
  body_b64 : string;
}

type encrypted_asset_put = {
  circle_id : string;
  path : string option;
  slot_ref : string option;
  state_ref : string option;
  content_type : string;
  encoding : string option;
  key_id : string;
  plaintext_hash : string;
  padding_class : string option;
  activate_after_epoch : int64 option;
  expire_after_epoch : int64 option;
  metadata_mode : Circles.metadata_mode option;
  ciphertext_b64 : string;
}

type exec_result = {
  success : bool;
  effort_used : int;
  compute_trace_root : string option;
  compute_steps : int64 option;
  compute_operations : int64 option;
  compute_exit : int option;
  compute_fault : string option;
  response_value : Circle_wasm_codec.response option;
  response_status : int;
  storage_tbl : (string, string) Hashtbl.t;
  events : wasm_event list;
  spawns : spawn list;
  assets : asset_put list;
  encrypted_assets : encrypted_asset_put list;
  hfhe_transcript : Circle_hfhe_transcript.entry list;
  error : string option;
}

exception Check_receipt_mismatch

type exec_error =
  | Rejected of string
  | Refused of string * Circle_hfhe_transcript.entry list
  | Unavailable of string

let error_message = function
  | Rejected message
  | Refused (message, _)
  | Unavailable message -> message

let plain = function
  | Error (Refused (reason, _)) -> Error (Rejected reason)
  | result -> result

type storage_cache_entry = {
  storage_json : Yojson.Safe.t list;
  mutable seeded_in_native : bool;
  weight : int;
}

let storage_payload_cache : (string, storage_cache_entry) Hashtbl.t =
  Hashtbl.create 8

let code_seed_cache : (string, unit) Hashtbl.t =
  Hashtbl.create 8

let storage_payload_cache_limit = 16
let storage_payload_cache_byte_limit = 48 * 1024 * 1024
let storage_payload_cache_bytes = ref 0
let code_seed_cache_limit = 128

let code_cache_key code_b64 =
  Digestif.SHA256.(to_hex (digest_string code_b64))

let string_starts_with ~prefix value =
  let prefix_len = String.length prefix in
  String.length value >= prefix_len
  && String.sub value 0 prefix_len = prefix

let decode_b64_field name = function
  | `String value ->
    begin
      try
        Ok (Base64.decode_exn value)
      with e ->
        Error
          (Printf.sprintf
             "invalid %s base64: %s"
             name
             (Printexc.to_string e))
    end
  | _ ->
    Error (Printf.sprintf "invalid %s encoding" name)

let read_process_json ?(optional = false) ?check ?call payload =
  Circle_wasm_hfhe_backend.ensure_registered ();
  let active_update = match payload with
    | `Assoc fields -> List.assoc_opt "meter_guest_writes" fields = Some (`Bool true)
      && List.assoc_opt "is_view" fields = Some (`Bool false)
      && List.assoc_opt "execution_profile" fields = Some (`String "standard")
    | _ -> false in
  let isolated = match payload with
    | `Assoc fields -> List.assoc_opt "stable_errors" fields = Some (`Bool true)
      && (Option.is_some call || List.assoc_opt "execution_profile" fields = Some (`String "standard"))
    | _ -> false in
  let* native = if isolated || Option.is_some check then
    Circle_wasm_worker.run_checked ~optional ~active_update ~check ?call:(Option.map (fun call raw ->
      let* response = call (Yojson.Safe.from_string raw) in
      Lwt.return (Yojson.Safe.to_string response)) call) (Yojson.Safe.to_string payload)
  else match call with
    | None when optional -> Exec_resource.detach (fun () ->
        let body = Yojson.Safe.to_string payload in
        Circle_wasm_native.run_json_classified ~optional:true body) ()
    | None ->
      let body = Yojson.Safe.to_string payload in
      Exec_resource.detach (fun () -> Circle_wasm_native.run_json_classified
        ~input_limit:(if active_update then Circle_wasm_native.max_update_input_bytes
          else Circle_wasm_native.max_input_bytes) body) ()
    | Some call ->
      let body = Yojson.Safe.to_string payload in
      Circle_wasm_native.run_call (fun raw ->
        let* response = call (Yojson.Safe.from_string raw) in
        Lwt.return (Yojson.Safe.to_string response)) body
  in
  match native with
  | Error (Circle_wasm_native.Rejected e) ->
    Lwt.return (Error (Rejected e))
  | Error (Circle_wasm_native.Unavailable e) ->
    Lwt.return (Error (Unavailable e))
  | Ok raw ->
    begin
      try
        Lwt.return (Ok (Yojson.Safe.from_string raw))
      with e ->
        Lwt.return
          (Error
             (Unavailable
                (Printf.sprintf
                   "invalid native wasm runtime response: %s"
                   (Printexc.to_string e))))
    end

let export_info_of_yojson = function
  | `Assoc fields ->
    begin
      match List.assoc_opt "name" fields, List.assoc_opt "kind" fields with
      | Some (`String name), Some (`String kind) ->
        Ok { name; kind }
      | _ ->
        Error "invalid wasm export descriptor"
    end
  | _ ->
    Error "invalid wasm export descriptor"

let descriptor_of_yojson = function
  | `Assoc fields ->
    let exports =
      match List.assoc_opt "exports" fields with
      | Some (`List values) ->
        let parsed = List.map export_info_of_yojson values in
        begin
          match List.find_opt (function Error _ -> true | Ok _ -> false) parsed with
          | Some (Error e) -> Error e
          | _ ->
            Ok
              (List.filter_map
                 (function
                   | Ok value -> Some value
                   | Error _ -> None)
                 parsed)
        end
      | _ ->
        Ok []
    in
    begin
      match exports with
      | Error e -> Error e
      | Ok exports ->
        let manifest =
          match List.assoc_opt "manifest" fields with
          | Some `Null | None -> None
          | Some json -> Some json in
        Ok { exports; manifest }
    end
  | _ ->
    Error "invalid wasm descriptor"

let make_storage_pairs_json storage_tbl =
  Hashtbl.fold
    (fun key value acc ->
      (`Assoc [
         "key_b64", `String (Base64.encode_exn key);
         "value_b64", `String (Base64.encode_exn value);
       ]) :: acc)
    storage_tbl
    []
  |> List.rev

let base64_size len =
  ((len + 2) / 3) * 4

let storage_payload_weight storage_tbl =
  Hashtbl.fold
    (fun key value total ->
      total + base64_size (String.length key)
      + base64_size (String.length value)
      + 128)
    storage_tbl
    0

let remove_storage_cache key =
  match Hashtbl.find_opt storage_payload_cache key with
  | None ->
    ()
  | Some entry ->
    Hashtbl.remove storage_payload_cache key;
    storage_payload_cache_bytes :=
      max 0 (!storage_payload_cache_bytes - entry.weight)

let storage_payload_cache_stats () =
  Hashtbl.length storage_payload_cache, !storage_payload_cache_bytes

let storage_payload_cache_mem key =
  Hashtbl.mem storage_payload_cache key

let clear_storage_payload_cache () =
  Hashtbl.reset storage_payload_cache;
  storage_payload_cache_bytes := 0

let reserve_storage_payload_cache incoming_weight =
  if
    Hashtbl.length storage_payload_cache >= storage_payload_cache_limit
    || !storage_payload_cache_bytes + incoming_weight
       > storage_payload_cache_byte_limit
  then
    clear_storage_payload_cache ()

let cached_storage_entry storage_cache_key storage_tbl =
  match Hashtbl.find_opt storage_payload_cache storage_cache_key with
  | Some entry -> entry
  | None ->
    let weight = storage_payload_weight storage_tbl in
    let entry =
      {
        storage_json = make_storage_pairs_json storage_tbl;
        seeded_in_native = false;
        weight;
      } in
    if weight <= storage_payload_cache_byte_limit then begin
      reserve_storage_payload_cache weight;
      Hashtbl.replace storage_payload_cache storage_cache_key entry;
      storage_payload_cache_bytes := !storage_payload_cache_bytes + weight
    end;
    entry

let code_seeded code_key =
  Hashtbl.mem code_seed_cache code_key

let mark_code_seeded code_key =
  if
    not (Hashtbl.mem code_seed_cache code_key)
    && Hashtbl.length code_seed_cache >= code_seed_cache_limit
  then
    Hashtbl.reset code_seed_cache;
  Hashtbl.replace code_seed_cache code_key ()

let decode_storage_tbl = function
  | `List items ->
    let tbl = Hashtbl.create (max 8 (List.length items)) in
    let rec loop = function
      | [] -> Ok tbl
      | (`Assoc fields) :: rest ->
        begin
          match List.assoc_opt "key_b64" fields, List.assoc_opt "value_b64" fields with
          | Some key_json, Some value_json ->
            begin
              match decode_b64_field "storage key" key_json, decode_b64_field "storage value" value_json with
              | Ok key, Ok value ->
                Hashtbl.replace tbl key value;
                loop rest
              | Error e, _
              | _, Error e ->
                Error e
            end
          | _ ->
            Error "invalid wasm storage pair"
        end
      | _ :: _ ->
        Error "invalid wasm storage pair"
    in
    loop items
  | _ ->
    Error "invalid wasm storage table"

let decode_events = function
  | `List items ->
    let rec loop acc = function
      | [] -> Ok (List.rev acc)
      | (`Assoc fields) :: rest ->
        begin
          match List.assoc_opt "topic_b64" fields, List.assoc_opt "data_b64" fields with
          | Some topic_json, Some data_json ->
            begin
              match decode_b64_field "event topic" topic_json, decode_b64_field "event data" data_json with
              | Ok topic, Ok data ->
                loop ({ topic; data } :: acc) rest
              | Error e, _
              | _, Error e ->
                Error e
            end
          | _ ->
            Error "invalid wasm event"
        end
      | _ :: _ ->
        Error "invalid wasm event"
    in
    loop [] items
  | _ ->
    Error "invalid wasm events"

let decode_spawn = function
  | `Assoc fields ->
    begin
      match
        List.assoc_opt "circle_id" fields,
        List.assoc_opt "owner_mode" fields,
        List.assoc_opt "spawn_nonce" fields,
        List.assoc_opt "payload_json" fields
      with
      | Some (`String circle_id),
        Some (`String owner_mode_s),
        Some (`Int spawn_nonce),
        Some (`String payload_json) ->
        begin
          match Circles.spawn_owner_of_string owner_mode_s with
          | Ok owner_mode ->
            Ok {
              circle_id;
              owner_mode;
              spawn_nonce;
              payload_json;
            }
          | Error e ->
            Error e
        end
      | _ ->
        Error "invalid wasm spawn effect"
    end
  | _ ->
    Error "invalid wasm spawn effect"

let decode_spawns = function
  | `List items ->
    let parsed = List.map decode_spawn items in
    begin
      match List.find_opt (function Error _ -> true | Ok _ -> false) parsed with
      | Some (Error e) -> Error e
      | _ ->
        Ok
          (List.filter_map
             (function
               | Ok value -> Some value
               | Error _ -> None)
             parsed)
    end
  | `Null ->
    Ok []
  | _ ->
    Error "invalid wasm spawns"

let decode_asset_put = function
  | `Assoc fields ->
    begin
      match
        List.assoc_opt "circle_id" fields,
        List.assoc_opt "path" fields,
        List.assoc_opt "content_type" fields,
        List.assoc_opt "encoding" fields,
        List.assoc_opt "body_b64" fields
      with
      | Some (`String circle_id),
        Some (`String path),
        Some (`String content_type),
        encoding_json,
        Some (`String body_b64) ->
        let encoding =
          match encoding_json with
          | Some (`String value) -> Some value
          | Some `Null | None -> None
          | _ -> Some "__invalid__"
        in
        if encoding = Some "__invalid__" then
          Error "invalid wasm asset effect"
        else
          Ok {
            circle_id;
            path;
            content_type;
            encoding;
            body_b64;
          }
      | _ ->
        Error "invalid wasm asset effect"
    end
  | _ ->
    Error "invalid wasm asset effect"

let decode_assets = function
  | `List items ->
    let parsed = List.map decode_asset_put items in
    begin
      match List.find_opt (function Error _ -> true | Ok _ -> false) parsed with
      | Some (Error e) -> Error e
      | _ ->
        Ok
          (List.filter_map
             (function
               | Ok value -> Some value
               | Error _ -> None)
             parsed)
    end
  | `Null ->
    Ok []
  | _ ->
    Error "invalid wasm asset effects"

let decode_optional_string_field name fields =
  match List.assoc_opt name fields with
  | Some (`String value) -> Ok (Some value)
  | Some `Null | None -> Ok None
  | _ -> Error ("invalid wasm encrypted asset effect")

let decode_optional_i64_field name fields =
  match List.assoc_opt name fields with
  | Some (`String value) ->
    begin
      try Ok (Some (Int64.of_string value))
      with _ -> Error ("invalid wasm encrypted asset effect")
    end
  | Some (`Int value) -> Ok (Some (Int64.of_int value))
  | Some (`Intlit value) ->
    begin
      try Ok (Some (Int64.of_string value))
      with _ -> Error ("invalid wasm encrypted asset effect")
    end
  | Some `Null | None -> Ok None
  | _ -> Error ("invalid wasm encrypted asset effect")

let lower_hex64 value =
  String.length value = 64
  && String.for_all
       (function
        | '0' .. '9' | 'a' .. 'f' -> true
        | _ -> false)
       value

let decode_compute_trace fields =
  match
    List.assoc_opt "compute_trace_root" fields,
    decode_optional_i64_field "compute_steps" fields,
    decode_optional_i64_field "compute_operations" fields
  with
  | (None | Some `Null), Ok None, Ok None -> Ok (None, None, None)
  | Some (`String root), Ok (Some steps), Ok (Some operations)
    when lower_hex64 root && steps > 0L && operations > 0L ->
    Ok (Some root, Some steps, Some operations)
  | _ -> Error "invalid wasm compute trace"

let decode_encrypted_asset_put = function
  | `Assoc fields ->
    begin
      match
        List.assoc_opt "circle_id" fields,
        decode_optional_string_field "path" fields,
        decode_optional_string_field "slot_ref" fields,
        decode_optional_string_field "state_ref" fields,
        List.assoc_opt "content_type" fields,
        decode_optional_string_field "encoding" fields,
        List.assoc_opt "key_id" fields,
        List.assoc_opt "plaintext_hash" fields,
        decode_optional_string_field "padding_class" fields,
        decode_optional_i64_field "activate_after_epoch" fields,
        decode_optional_i64_field "expire_after_epoch" fields,
        decode_optional_string_field "metadata_mode" fields,
        List.assoc_opt "ciphertext_b64" fields
      with
      | Some (`String circle_id),
        Ok path,
        Ok slot_ref,
        Ok state_ref,
        Some (`String content_type),
        Ok encoding,
        Some (`String key_id),
        Some (`String plaintext_hash),
        Ok padding_class,
        Ok activate_after_epoch,
        Ok expire_after_epoch,
        Ok metadata_mode_s,
        Some (`String ciphertext_b64) ->
        let metadata_mode =
          match metadata_mode_s with
          | Some raw_mode ->
            begin
              match Circles.metadata_mode_of_string raw_mode with
              | Ok mode -> Ok (Some mode)
              | Error e -> Error e
            end
          | None -> Ok None
        in
        begin
          match metadata_mode with
          | Ok metadata_mode ->
            Ok {
              circle_id;
              path;
              slot_ref;
              state_ref;
              content_type;
              encoding;
              key_id;
              plaintext_hash;
              padding_class;
              activate_after_epoch;
              expire_after_epoch;
              metadata_mode;
              ciphertext_b64;
            }
          | Error e ->
            Error e
        end
      | _ ->
        Error "invalid wasm encrypted asset effect"
    end
  | _ ->
    Error "invalid wasm encrypted asset effect"

let decode_encrypted_assets = function
  | `List items ->
    let parsed = List.map decode_encrypted_asset_put items in
    begin
      match List.find_opt (function Error _ -> true | Ok _ -> false) parsed with
      | Some (Error e) -> Error e
      | _ ->
        Ok
          (List.filter_map
             (function
               | Ok value -> Some value
               | Error _ -> None)
             parsed)
    end
  | `Null ->
    Ok []
  | _ ->
    Error "invalid wasm encrypted asset effects"

let compute_storage_payload action cache_key fields =
  `Assoc
    ([
      "action", `String action;
      "compute_storage_cache_key", `String cache_key;
    ] @ fields)

let compute_storage_status cache_key =
  read_process_json
    (compute_storage_payload "compute_storage_status" cache_key [])

let compute_storage_drop cache_key =
  read_process_json
    (compute_storage_payload "compute_storage_drop" cache_key [])

let compute_self_test () =
  read_process_json (`Assoc ["action", `String "compute_self_test"])

let profile_name = function
  | Standard -> "standard"
  | Manifest -> "manifest"
  | Compute -> "compute"

let float_id = "wasm_float:arith_nan_7fc00000_7ff8000000000000:operand_calls:metered_helpers:v1"

let float_enabled = function Rule_graph.Active -> true | Rule_graph.Prior -> false

let inspect_fields mode fields =
  match mode with
  | Rule_graph.Prior -> fields
  | Rule_graph.Active -> ("inspect_policy", `Bool true) :: fields

let table_fields ?code_mode mode fields =
  let fields = match Option.value code_mode ~default:mode with
    | Rule_graph.Prior -> fields
    | Rule_graph.Active -> ("code_limit", `Bool true) :: fields in
  match mode with
  | Rule_graph.Prior -> fields
  | Rule_graph.Active ->
    ("table_limit", `Bool true) :: ("stable_errors", `Bool true) :: fields

let validate ?(optional = false) ?(execution_profile = Standard) ?(float_mode = Rule_graph.Prior)
    ?(inspect_mode = Rule_graph.Prior) ~table_mode code_b64 =
  let payload =
    `Assoc (table_fields table_mode (inspect_fields inspect_mode ((if optional then ["is_view", `Bool true] else []) @ [
      "action", `String "validate";
      "float_mode", `Bool (float_enabled float_mode);
      "code_b64", `String code_b64;
      "execution_profile", `String (profile_name execution_profile);
    ]))) in
  let* json_result = read_process_json ~optional payload in
  match json_result with
  | Error _ as e ->
    Lwt.return e
  | Ok json ->
    Lwt.return (Result.map_error (fun e -> Rejected e) (descriptor_of_yojson json))

let describe ?(optional = false) ?(execution_profile = Standard) ?(float_mode = Rule_graph.Prior)
    ?(inspect_mode = Rule_graph.Prior) ~table_mode code_b64 =
  let payload =
    `Assoc (table_fields table_mode (inspect_fields inspect_mode ((if optional then ["is_view", `Bool true] else []) @ [
      "action", `String "describe";
      "float_mode", `Bool (float_enabled float_mode);
      "code_b64", `String code_b64;
      "execution_profile", `String (profile_name execution_profile);
    ]))) in
  let* json_result = read_process_json ~optional payload in
  match json_result with
  | Error _ as e ->
    Lwt.return e
  | Ok json ->
    Lwt.return (Result.map_error (fun e -> Rejected e) (descriptor_of_yojson json))

let execution_profile_name = profile_name

let input_receipt_bytes =
  let entry = Circle_hfhe_transcript.{
    method_name = String.make 64 '\000';
    request_hash = String.make 64 '0';
    response_hash = String.make 64 '0';
    result = None;
  } in
  List.init Circle_hfhe_transcript.max_entries (fun _ -> entry)
  |> Circle_hfhe_transcript.entries_json
  |> Yojson.Safe.to_string
  |> String.length

let rec execute_profile ~enhanced_update ~host_name ~check
    ~table_mode
    ~code_mode
    ~memory_bytes
    ~guest_bytes
    ~inspect_mode
    ~proof_mode
    ~call
    ~code_b64
    ~export_name
    ~request_bytes
    ~storage_tbl
    ~storage_cache_key
    ~caller
    ~address
    ~tx_hash
    ~current_epoch
    ~hfhe_caps
    ~hfhe_pubkeys
    ~hfhe_active_key
    ~hfhe_strict
    ~keyed
    ~math
    ~float_mode
    ~hfhe_mode
    ~public_reads
    ~fuel_limit
    ~compute_storage_cache_key
    ~compute_session_scope
    ~execution_profile
    ~is_view
    ~update_policy =
  let code_key = code_cache_key code_b64 in
  let active_update = enhanced_update && execution_profile = Standard && not is_view in
  let payload ~code ~storage ~storage_key ~hfhe_mode =
    let fields = [
      "action", `String "execute";
      "float_mode", `Bool (float_enabled float_mode);
      "code_cache_key", `String code_key;
      "code_b64", code;
      "export_name", `String export_name;
      "request_b64", `String (Base64.encode_exn request_bytes);
      "storage_cache_key", storage_key;
      "storage_pairs", storage;
      "caller", `String caller;
      "address", `String address;
      "tx_hash", `String tx_hash;
      "current_epoch", `Int current_epoch;
      "hfhe_caps", `List (List.map (fun value -> `String value) hfhe_caps);
      "hfhe_pubkeys", `List (List.map (fun (addr, pubkey_b64) ->
        `Assoc ["addr", `String addr; "pubkey_b64", `String pubkey_b64]) hfhe_pubkeys);
      "hfhe_active_key", (match hfhe_active_key with
        | Some (key_id, pubkey_b64, seckey_b64) ->
          `Assoc ["key_id", `String key_id; "pubkey_b64", `String pubkey_b64;
            "seckey_b64", `String seckey_b64]
        | None -> `Null);
      "hfhe_strict", `Bool hfhe_strict;
      "math", `Bool math;
      "hfhe_receipt_mode", `String (Circle_hfhe_transcript.mode_name hfhe_mode);
      "hfhe_receipt_entries", Circle_hfhe_transcript.entries_json
        (Circle_hfhe_transcript.mode_entries hfhe_mode);
      "public_reads", `List (List.map Circle_wasm_public_read.yojson_of_snapshot public_reads);
      "fuel_limit", `Int fuel_limit;
      "compute_storage_cache_key", (match compute_storage_cache_key with
        | Some key -> `String key | None -> `Null);
      "compute_session_scope", (match compute_session_scope with
        | Some scope -> `String scope | None -> `Null);
      "execution_profile", `String (execution_profile_name execution_profile);
      "is_view", `Bool is_view;
      "update_policy", `Bool update_policy;
    ] in
    let fields = if active_update then ("meter_guest_writes", `Bool true) :: fields else fields in
    let fields = match memory_bytes with
      | None -> fields | Some bytes -> ("memory_bytes", `Int bytes) :: fields in
    let fields = match guest_bytes with
      | None -> fields | Some bytes -> ("guest_bytes", `Int bytes) :: fields in
    let fields = match check with
      | None -> fields
      | Some (work, _) -> ("check_work", `Int work) :: fields in
    let fields = match host_name with
      | None -> fields
      | Some (wire, host) -> ("host_name", `List [`String wire; `String host]) :: fields in
    let fields = if keyed then ("proof_key", `Bool true) :: fields else fields in
    `Assoc (table_fields ~code_mode table_mode (inspect_fields inspect_mode (match proof_mode with
      | Rule_graph.Prior -> fields
      | Rule_graph.Active -> ("hfhe_pairs", `Bool true) :: fields))) in
  let input_check = match proof_mode with
    | Rule_graph.Prior -> Ok ()
    | Rule_graph.Active ->
      let entries_size = Circle_hfhe_transcript.mode_entries hfhe_mode
        |> Circle_hfhe_transcript.entries_json
        |> Json_tree.measure ~limit:input_receipt_bytes in
      begin match entries_size with
      | None -> Error "input too large"
      | Some _ ->
        let storage = make_storage_pairs_json storage_tbl in
        let full = payload ~code:(`String code_b64)
          ~storage:(`List storage)
          ~storage_key:(match storage, storage_cache_key with
            | _ :: _, Some key -> `String key | _ -> `Null)
          ~hfhe_mode:Circle_hfhe_transcript.Capture in
        let limit = match call with
          | None when active_update ->
            Circle_wasm_native.max_update_input_bytes
          | None -> Circle_wasm_native.max_input_bytes
          | Some _ -> Circle_wasm_native.max_call_input_bytes in
        match Json_tree.measure ~limit:(limit - input_receipt_bytes + 2) full with
        | Some _ -> Ok ()
        | None -> Error "input too large"
      end in
  let isolated = Option.is_some check || (table_mode = Rule_graph.Active
    && (execution_profile = Standard || Option.is_some call)) in
  let initial_allow_code_cache_only = not isolated && code_seeded code_key in
  let initial_allow_cache_only =
    match storage_cache_key with
    | Some key ->
      begin
        match Hashtbl.find_opt storage_payload_cache key with
        | Some entry -> not isolated && entry.seeded_in_native
        | None -> false
      end
    | None -> false in
  let rec dispatch ~allow_cache_only ~allow_code_cache_only =
    let use_compute_storage = Option.is_some compute_storage_cache_key in
    let storage_entry =
      if use_compute_storage then None
      else Option.map (fun key -> cached_storage_entry key storage_tbl) storage_cache_key in
    let use_cache_only =
      allow_cache_only
      && Option.value
           ~default:false
           (Option.map (fun entry -> entry.seeded_in_native
             && (proof_mode = Rule_graph.Prior || entry.storage_json <> [])) storage_entry) in
    let use_code_cache_only =
      allow_code_cache_only
      && code_seeded code_key in
    let storage_json =
      if use_compute_storage || use_cache_only then
        `Null
      else
        match storage_entry with
        | Some entry -> `List entry.storage_json
        | None -> `List (make_storage_pairs_json storage_tbl) in
    let storage_cache_key_json =
      if use_compute_storage then
        `Null
      else if use_cache_only then
        match storage_cache_key with
        | Some key -> `String key
        | None -> `Null
      else
        match storage_json, storage_cache_key with
        | `List [], _ -> `Null
        | _, Some key -> `String key
        | _, None -> `Null in
    let payload = payload
      ~code:(if use_code_cache_only then `Null else `String code_b64)
      ~storage:storage_json ~storage_key:storage_cache_key_json ~hfhe_mode in
    let* json_result = read_process_json ~optional:is_view ?check:(Option.map snd check) ?call payload in
    match json_result with
    | Error (Rejected e)
      when use_code_cache_only
           && string_starts_with ~prefix:"missing wasm module cache:" e ->
      dispatch ~allow_cache_only ~allow_code_cache_only:false
    | Error (Rejected e)
      when use_cache_only
           && string_starts_with ~prefix:"missing storage cache:" e ->
      dispatch ~allow_cache_only:false ~allow_code_cache_only
    | Error _ as e ->
      Lwt.return e
    | Ok json as ok ->
      begin
        (if not is_view && not isolated then match json with
         | `Assoc fields when List.assoc_opt "code_retained" fields = Some (`Bool true) ->
           mark_code_seeded code_key
         | _ -> Hashtbl.remove code_seed_cache code_key);
        match storage_entry with
        | Some entry when not use_cache_only ->
          entry.seeded_in_native <- not isolated
        | _ ->
          ()
      end;
      Lwt.return ok in
  let* json_result =
    match input_check with
    | Error reason -> Lwt.return_error (Rejected reason)
    | Ok () -> dispatch
      ~allow_cache_only:initial_allow_cache_only
      ~allow_code_cache_only:initial_allow_code_cache_only
  in
  decode_execution ?host_name ~storage_tbl json_result

and decode_execution ?host_name ~storage_tbl json_result =
  match json_result with
  | Ok (`Assoc ["check_receipt_mismatch", `Bool true]) -> Lwt.fail Check_receipt_mismatch
  | Error e ->
    Lwt.return (Error e)
  | Ok (`Assoc fields) when List.mem_assoc "check_refusal" fields ->
    (match List.assoc_opt "check_refusal" fields, List.assoc_opt "hfhe_receipt_entries" fields with
    | Some (`String reason), Some raw ->
      (match Circle_hfhe_transcript.entries_of_json ?host_name raw with
      | Ok entries -> Lwt.return_error (Refused (reason, entries))
      | Error why -> Lwt.return_error (Unavailable why))
    | _ -> Lwt.return_error (Unavailable "circle check refusal differs"))
  | Ok (`Assoc fields) ->
    begin
      match List.assoc_opt "unavailable" fields with
      | Some (`String reason) ->
        Lwt.return (Error (Unavailable reason))
      | _ ->
        begin
          match
            List.assoc_opt "success" fields,
            List.assoc_opt "status_code" fields,
            List.assoc_opt "effort_used" fields,
            List.assoc_opt "response_b64" fields,
            List.assoc_opt "storage_pairs" fields,
            List.assoc_opt "events" fields,
            List.assoc_opt "hfhe_receipt_entries" fields
          with
          | Some (`Bool success),
            Some (`Int status_code),
            Some (`Int effort_used),
            Some response_json,
            Some storage_json,
            Some events_json,
            Some hfhe_transcript_json ->
            begin
              let storage_decode_result =
                match storage_json with
                | `Null when not success ->
                  Ok storage_tbl
                | `Null ->
                  Ok (Hashtbl.copy storage_tbl)
                | _ ->
                  decode_storage_tbl storage_json in
              let spawns_json =
                match List.assoc_opt "spawns" fields with
                | Some value -> value
                | None -> `Null
              in
              let assets_json =
                match List.assoc_opt "assets" fields with
                | Some value -> value
                | None -> `Null
              in
              let encrypted_assets_json =
                match List.assoc_opt "encrypted_assets" fields with
                | Some value -> value
                | None -> `Null
              in
              let transcript = Circle_hfhe_transcript.entries_of_json ?host_name hfhe_transcript_json in
              match
                storage_decode_result,
                decode_events events_json,
                decode_spawns spawns_json,
                decode_assets assets_json,
                decode_encrypted_assets encrypted_assets_json,
                transcript,
                decode_compute_trace fields,
                (match response_json with
                 | `Null -> Ok None
                 | _ ->
                   begin
                     match decode_b64_field "wasm response" response_json with
                     | Ok raw ->
                       begin
                         match Circle_wasm_codec.decode_response raw with
                         | Ok value -> Ok (Some value)
                         | Error e -> Error e
                       end
                     | Error e -> Error e
                   end)
              with
              | Ok storage_tbl, Ok events, Ok spawns, Ok assets,
                Ok encrypted_assets, Ok hfhe_transcript,
                Ok (compute_trace_root, compute_steps, compute_operations),
                Ok response_value ->
                let error =
                  match List.assoc_opt "error" fields with
                  | Some (`String msg) -> Some msg
                  | _ -> None in
                Lwt.return
                  (Ok {
                     success;
                     effort_used;
                     compute_trace_root;
                     compute_steps;
                     compute_operations;
                     compute_exit = (match List.assoc_opt "compute_exit" fields with
                       | Some (`Int code) when code >= Int32.to_int Int32.min_int
                           && code <= Int32.to_int Int32.max_int -> Some code
                       | _ -> None);
                     compute_fault = (match List.assoc_opt "compute_fault" fields with
                       | Some (`String code) -> Some code | _ -> None);
                     response_value;
                     response_status = status_code;
                     storage_tbl;
                     events;
                     spawns;
                     assets;
                     encrypted_assets;
                     hfhe_transcript;
                     error;
                   })
              | Error e, _, _, _, _, _, _, _
              | _, Error e, _, _, _, _, _, _
              | _, _, Error e, _, _, _, _, _
              | _, _, _, Error e, _, _, _, _
              | _, _, _, _, Error e, _, _, _
              | _, _, _, _, _, Error e, _, _
              | _, _, _, _, _, _, Error e, _
              | _, _, _, _, _, _, _, Error e ->
                Lwt.return (Error (match transcript with
                  | Ok entries -> Refused (e, entries)
                  | Error _ -> Rejected e))
            end
          | _ ->
            Lwt.return (Error (Rejected "invalid wasm execution response"))
        end
    end
  | Ok _ ->
    Lwt.return (Error (Rejected "invalid wasm execution response"))

type replay_step = {
  request_bytes : string;
  tx_hash : string;
  epoch : int;
  fuel : int;
  memory : int;
  guest : int;
}

let execute_with_profile = execute_profile ~enhanced_update:false ~check:None

let replay_compute ~code_mode ~table_mode ~code_b64 ~cache_key ~root ~entries ~bytes ~scope ~caller ~address steps =
  let refused reason = Lwt.return_error (Rejected reason) in
  if steps = [] || List.length steps > 64 then refused "compute replay step count"
  else if List.exists (fun step -> step.fuel <= 0 || step.epoch < 0) steps then
    refused "compute replay step refused"
  else
    let fuel = List.fold_left (fun sum step -> match sum with
      | Some sum when step.fuel <= 10_000_000 - sum -> Some (sum + step.fuel)
      | _ -> None) (Some 0) steps in
    if Option.is_none fuel then refused "compute replay fuel limit" else
      let fields step = `Assoc (table_fields ~code_mode:(code_mode step.epoch) table_mode [
        "action", `String "execute";
        "code_b64", `String code_b64;
        "code_cache_key", `String (code_cache_key code_b64);
        "export_name", `String "octra_query";
        "request_b64", `String (Base64.encode_exn step.request_bytes);
        "compute_storage_cache_key", `String cache_key;
        "compute_storage_root", `String root;
        "compute_storage_entries", `Int entries;
        "compute_storage_bytes", `Intlit (Int64.to_string bytes);
        "compute_session_scope", `String scope;
        "storage_pairs", `Null;
        "caller", `String caller;
        "address", `String address;
        "tx_hash", `String step.tx_hash;
        "current_epoch", `Int step.epoch;
        "execution_profile", `String "compute";
        "is_view", `Bool true;
        "hfhe_strict", `Bool true;
        "fuel_limit", `Int step.fuel;
        "memory_bytes", `Int step.memory;
        "guest_bytes", `Int step.guest;
      ]) in
      let payloads = List.map fields steps in
      let size = List.fold_left (fun total value -> match total with
        | None -> None
        | Some total -> Option.map ((+) total)
            (Json_tree.measure ~limit:(8_000_000 - total) value)) (Some 0) payloads in
      match size with
      | None -> refused "compute replay input size"
      | Some _ ->
        let payload = `Assoc ["action", `String "compute_replay";
          "execution_profile", `String "compute"; "is_view", `Bool true;
          "replay_steps", `List (List.map (fun value -> `String (Yojson.Safe.to_string value)) payloads)] in
        let* result = read_process_json ~optional:true payload in
        match result with
        | Error _ as error -> Lwt.return error
        | Ok (`Assoc ["replies", `List replies]) when List.length replies = List.length steps ->
          let rec decode saved = function
            | [] -> Lwt.return_ok (List.rev saved)
            | raw :: rest ->
              let* result = decode_execution ~storage_tbl:(Hashtbl.create 0) (Ok raw) in
              (match plain result with Error _ as error -> Lwt.return error
                | Ok value -> decode (value :: saved) rest) in
          decode [] replies
        | Ok _ -> Lwt.return_error (Unavailable "compute replay response differs")

let execute_checked ~enhanced_update ~host_name ~check
    ~table_mode
    ~inspect_mode
    ~proof_mode
    ~call
    ~code_b64
    ~export_name
    ~request_bytes
    ~storage_tbl
    ~storage_cache_key
    ~caller
    ~address
    ~tx_hash
    ~current_epoch
    ~hfhe_caps
    ~hfhe_pubkeys
    ~hfhe_active_key
    ~hfhe_strict
    ~keyed
    ~math
    ~float_mode
    ~hfhe_mode
    ~public_reads
    ~fuel_limit
    ~is_view
    ~update_policy =
  execute_profile ~enhanced_update ~host_name ~check
    ~table_mode
    ~code_mode:table_mode
    ~memory_bytes:None
    ~guest_bytes:None
    ~inspect_mode
    ~proof_mode
    ~call
    ~code_b64
    ~export_name
    ~request_bytes
    ~storage_tbl
    ~storage_cache_key
    ~caller
    ~address
    ~tx_hash
    ~current_epoch
    ~hfhe_caps
    ~hfhe_pubkeys
    ~hfhe_active_key
    ~hfhe_strict
    ~keyed
    ~math
    ~float_mode
    ~hfhe_mode
    ~public_reads
    ~fuel_limit
    ~compute_storage_cache_key:None
    ~compute_session_scope:None
    ~execution_profile:Standard
    ~is_view
    ~update_policy

let execute = execute_checked ~enhanced_update:false ~host_name:None ~check:None

let execute_compute_with_storage_inner
    ~table_mode
    ~code_mode
    ~memory_bytes
    ~guest_bytes
    ~compute_session_scope
    ~compute_storage_cache_key
    ~code_b64
    ~export_name
    ~request_bytes
    ~storage_tbl
    ~storage_cache_key
    ~caller
    ~address
    ~tx_hash
    ~current_epoch
    ~hfhe_caps
    ~hfhe_pubkeys
    ~hfhe_active_key
    ~hfhe_strict
    ~keyed
    ~math
    ~float_mode
    ~hfhe_mode
    ~public_reads
    ~fuel_limit =
  Lwt.map plain (execute_with_profile ~host_name:None
    ~table_mode
    ~code_mode
    ~memory_bytes
    ~guest_bytes
    ~inspect_mode:Rule_graph.Prior
    ~proof_mode:Rule_graph.Prior
    ~call:None
    ~code_b64
    ~export_name
    ~request_bytes
    ~storage_tbl
    ~storage_cache_key
    ~caller
    ~address
    ~tx_hash
    ~current_epoch
    ~hfhe_caps
    ~hfhe_pubkeys
    ~hfhe_active_key
    ~hfhe_strict
    ~keyed
    ~math
    ~float_mode
    ~hfhe_mode
    ~public_reads
    ~fuel_limit
    ~compute_storage_cache_key
    ~compute_session_scope
    ~execution_profile:Compute
    ~is_view:true
    ~update_policy:false)

let execute_compute_with_storage
    ~table_mode
    ~compute_storage_cache_key
    ~code_b64
    ~export_name
    ~request_bytes
    ~storage_tbl
    ~storage_cache_key
    ~caller
    ~address
    ~tx_hash
    ~current_epoch
    ~hfhe_caps
    ~hfhe_pubkeys
    ~hfhe_active_key
    ~hfhe_strict
    ~keyed
    ~math
    ~float_mode
    ~hfhe_mode
    ~public_reads
    ~fuel_limit =
  execute_compute_with_storage_inner
    ~table_mode
    ~code_mode:table_mode
    ~memory_bytes:None
    ~guest_bytes:None
    ~compute_session_scope:None
    ~compute_storage_cache_key
    ~code_b64
    ~export_name
    ~request_bytes
    ~storage_tbl
    ~storage_cache_key
    ~caller
    ~address
    ~tx_hash
    ~current_epoch
    ~hfhe_caps
    ~hfhe_pubkeys
    ~hfhe_active_key
    ~hfhe_strict
    ~keyed
    ~math
    ~float_mode
    ~hfhe_mode
    ~public_reads
    ~fuel_limit

let execute_compute_isolated_with_storage
    ~table_mode
    ~code_mode
    ~memory_bytes
    ~guest_bytes
    ~compute_session_scope
    ~compute_storage_cache_key
    ~code_b64
    ~export_name
    ~request_bytes
    ~storage_tbl
    ~storage_cache_key
    ~caller
    ~address
    ~tx_hash
    ~current_epoch
    ~hfhe_caps
    ~hfhe_pubkeys
    ~hfhe_active_key
    ~hfhe_strict
    ~keyed
    ~math
    ~float_mode
    ~hfhe_mode
    ~public_reads
    ~fuel_limit =
  execute_compute_with_storage_inner
    ~table_mode
    ~code_mode
    ~memory_bytes:(Some memory_bytes)
    ~guest_bytes:(Some guest_bytes)
    ~compute_session_scope:(Some compute_session_scope)
    ~compute_storage_cache_key
    ~code_b64
    ~export_name
    ~request_bytes
    ~storage_tbl
    ~storage_cache_key
    ~caller
    ~address
    ~tx_hash
    ~current_epoch
    ~hfhe_caps
    ~hfhe_pubkeys
    ~hfhe_active_key
    ~hfhe_strict
    ~keyed
    ~math
    ~float_mode
    ~hfhe_mode
    ~public_reads
    ~fuel_limit

let execute_compute
    ~table_mode
    ~code_b64
    ~export_name
    ~request_bytes
    ~storage_tbl
    ~storage_cache_key
    ~caller
    ~address
    ~tx_hash
    ~current_epoch
    ~hfhe_caps
    ~hfhe_pubkeys
    ~hfhe_active_key
    ~hfhe_strict
    ~keyed
    ~math
    ~float_mode
    ~hfhe_mode
    ~public_reads
    ~fuel_limit =
  execute_compute_with_storage
    ~table_mode
    ~compute_storage_cache_key:None
    ~code_b64
    ~export_name
    ~request_bytes
    ~storage_tbl
    ~storage_cache_key
    ~caller
    ~address
    ~tx_hash
    ~current_epoch
    ~hfhe_caps
    ~hfhe_pubkeys
    ~hfhe_active_key
    ~hfhe_strict
    ~keyed
    ~math
    ~float_mode
    ~hfhe_mode
    ~public_reads
    ~fuel_limit