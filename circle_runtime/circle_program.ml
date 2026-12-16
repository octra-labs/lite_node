(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

open Lwt.Syntax

type execution =
  | Standard
  | Compute

type method_info = {
  name : string;
  view : bool;
  execution : execution;
}

type descriptor = {
  circle_id : string;
  info : Octra_core.Circles.circle_info;
  has_code : bool;
  code_hash : string;
  code_b64 : string option;
  code_bytes : int;
  methods : method_info list;
}

type octb = {
  bytecode : Octra_vm.Program_vm.instr array;
  profile : Octra_vm.Code_check.profile;
}

type code =
  | Octb of octb
  | Wasm of {
      code_b64 : string;
      code_raw : string;
      exports : Octra_core.Circle_wasm_host.export_info list;
      methods : method_info list;
      public_reads : Octra_core.Circle_wasm_public_read.declaration list;
    }

type loaded = {
  circle_id : string;
  info : Octra_core.Circles.circle_info;
  code : code;
}

type loaded_cache_entry = {
  loaded : loaded;
  updated_at : float;
  bytes : int;
}

let loaded_cache : (string, loaded_cache_entry) Hashtbl.t =
  Hashtbl.create 16

let view_loaded_cache : (string, loaded_cache_entry) Hashtbl.t = Hashtbl.create 16

let loaded_cache_ttl_secs = 300.0
let loaded_cache_limit = 64

let loaded_cache_key ?(float_mode=Octra_core.Rule_graph.Prior)
    ?(inspect_mode = Octra_core.Rule_graph.Prior)
    ~table_mode
    ?(manifest_profile=Octra_core.Circle_wasm_host.Manifest) circle_id
    (info : Octra_core.Circles.circle_info) =
  String.concat ":" [
    circle_id; Int64.to_string info.version; info.code_hash;
    Octra_core.Circle_wasm_host.profile_name manifest_profile;
    string_of_bool (Octra_core.Circle_wasm_host.float_enabled float_mode);
  ]
  |> fun key ->
    let key = match inspect_mode with
      | Octra_core.Rule_graph.Prior -> key
      | Octra_core.Rule_graph.Active -> key ^ ":inspect" in
    match table_mode with
    | Octra_core.Rule_graph.Prior -> key
    | Octra_core.Rule_graph.Active -> key ^ ":table"

let prune_loaded_cache loaded_cache =
  let now = Unix.gettimeofday () in
  let expired = ref [] in
  Hashtbl.iter
    (fun key entry ->
      if now -. entry.updated_at > loaded_cache_ttl_secs then
        expired := key :: !expired)
    loaded_cache;
  List.iter (fun key -> Hashtbl.remove loaded_cache key) !expired;
  let entries = Hashtbl.to_seq loaded_cache |> List.of_seq
    |> List.sort (fun (_, left) (_, right) -> Float.compare right.updated_at left.updated_at) in
  let rec keep slots bytes = function
    | [] -> ()
    | (key, entry) :: rest ->
      if slots > 0 && entry.bytes <= bytes then keep (slots - 1) (bytes - entry.bytes) rest
      else begin Hashtbl.remove loaded_cache key; keep slots bytes rest end in
  keep loaded_cache_limit (32 * 1024 * 1024) entries

let octb admitted = {
  bytecode = Octra_vm.Code_check.code admitted;
  profile = Octra_vm.Code_check.profile admitted;
}

let stored_read origin ~address ~view ~point_ops encoded raw project strict =
  let matches () = Option.fold ~none:false
    ~some:(fun reader -> Octra_core.Circle_origin.accepts reader ~address encoded) origin in
  match strict with
  | Error _ when not (Octra_vm.Program_envelope.is_program raw) && matches () ->
    Octra_vm.Code_check.decode_archive ~view ~point_ops raw
    |> Result.map project |> Result.map_error Octra_vm.Code_check.error_message
  | _ -> strict

let decode_bytecode ?(view = false) ?(trusted = []) ?(point_ops = false) code_b64 =
  try
    match
      Octra_vm.Code_check.decode_deploy
        ~view ~trusted ~point_ops (Base64.decode_exn code_b64)
    with
    | Ok admitted -> Ok (octb admitted)
    | Error e -> Error (Octra_vm.Code_check.error_message e)
  with
  | (Stack_overflow | Out_of_memory) as error -> raise error
  | e -> Error (Printexc.to_string e)

let installed_octb state ~legacy ~view ~point_ops raw =
  let module Check = Octra_vm.Code_check in
  Result.bind state (function
    | None -> legacy ()
    | Some slots -> Check.decode_program_source ~slots ~view ~point_ops raw
      |> Result.map octb |> Result.map_error Check.error_message)

let execution_name = function
  | Standard -> "standard"
  | Compute -> "compute"

let execution_of_manifest ~view fields =
  match List.assoc_opt "execution" fields with
  | None
  | Some (`String "standard") ->
    Ok Standard
  | Some (`String "compute") when view ->
    Ok Compute
  | Some (`String "compute") ->
    Error "compute method must be view-only"
  | Some (`String _) ->
    Error "invalid wasm method execution"
  | Some _ ->
    Error "invalid wasm method execution encoding"

let method_of_manifest = function
  | `Assoc fields ->
    begin
      match List.assoc_opt "name" fields, List.assoc_opt "view" fields with
      | Some (`String name), Some (`Bool view) ->
        begin
          match execution_of_manifest ~view fields with
          | Ok execution -> Ok { name; view; execution }
          | Error _ as error -> error
        end
      | _ ->
        Error "invalid wasm method descriptor"
    end
  | _ ->
    Error "invalid wasm method descriptor"

let parse_manifest_methods entries =
  let rec loop methods = function
    | [] -> Ok (List.rev methods)
    | entry :: rest ->
      begin
        match method_of_manifest entry with
        | Ok method_info -> loop (method_info :: methods) rest
        | Error _ as error -> error
      end
  in
  loop [] entries

let exported_wasm_methods descriptor =
  let names =
    (descriptor : Octra_core.Circle_wasm_host.descriptor).exports
    |> List.filter (fun (export : Octra_core.Circle_wasm_host.export_info) ->
      String.equal export.kind "function")
    |> List.map (fun (export : Octra_core.Circle_wasm_host.export_info) -> export.name)
  in
  let methods = ref [] in
  if List.mem "octra_query" names then
    methods := { name = "octra_query"; view = true; execution = Standard } :: !methods;
  if List.mem "octra_update" names then
    methods := { name = "octra_update"; view = false; execution = Standard } :: !methods;
  if List.mem "octra_http_request" names then
    methods := { name = "octra_http_request"; view = true; execution = Standard } :: !methods;
  List.rev !methods

let methods_of_wasm_descriptor descriptor =
  match (descriptor : Octra_core.Circle_wasm_host.descriptor).manifest with
  | None ->
    Ok (exported_wasm_methods descriptor)
  | Some (`Assoc fields) ->
    begin
      match List.assoc_opt "methods" fields with
      | None
      | Some (`List []) ->
        Ok (exported_wasm_methods descriptor)
      | Some (`List entries) ->
        parse_manifest_methods entries
      | Some _ ->
        Error "invalid wasm methods manifest"
    end
  | Some _ ->
    Error "invalid wasm manifest"

let execution_for_method methods method_name =
  match
    List.find_opt
      (fun method_info -> String.equal method_info.name method_name)
      methods
  with
  | Some method_info -> method_info.execution
  | None -> Standard

let yojson_of_method_info t =
  `Assoc [
    "name", `String t.name;
    "view", `Bool t.view;
    "execution", `String (execution_name t.execution);
  ]

let yojson_of_descriptor (t : descriptor) =
  `Assoc [
    "circle_id", `String t.circle_id;
    "runtime", `String (Octra_core.Circles.string_of_runtime t.info.runtime);
    "version", `String (Int64.to_string t.info.version);
    "owner", `String t.info.owner;
    "code_hash", `String t.code_hash;
    "has_program", `Bool t.has_code;
    "code_bytes", `Int t.code_bytes;
    "code_b64", `Null;
    "methods", `List (List.map yojson_of_method_info t.methods);
    "stable_root", `String t.info.stable_root;
    "assets_root", `String t.info.assets_root;
    "privacy_class", `String (Octra_core.Circles.string_of_privacy_class t.info.privacy_class);
    "browser_mode", `String (Octra_core.Circles.string_of_browser_mode t.info.browser_mode);
    "resource_mode", `String (Octra_core.Circles.string_of_resource_mode t.info.resource_mode);
    "limits", Octra_core.Circles.yojson_of_limits t.info.limits;
  ]

let describe
    ?origin
    ?snapshot
    ?(manifest_profile = Octra_core.Circle_wasm_host.Manifest)
    ?(float_mode = Octra_core.Rule_graph.Prior)
    ?(inspect_mode = Octra_core.Rule_graph.Prior)
    ~table_mode
    store
    circle_id =
  let* info_opt = Octra_core.Store_irmin.get_circle_info ?snapshot store circle_id in
  match info_opt with
  | None -> Lwt.return (Error "circle not found")
  | Some info ->
    let* code_opt = Octra_core.Store_irmin.get_circle_program_code_b64 ?snapshot store circle_id in
    begin
      match code_opt with
      | None ->
        Lwt.return (Ok {
          circle_id;
          info;
          has_code = false;
          code_hash = info.code_hash;
          code_b64 = None;
          code_bytes = 0;
          methods = [];
        })
      | Some code_b64 ->
        begin
          try
            let raw_code = Base64.decode_exn code_b64 in
            let actual_code_hash = Octra_core.Circles.sha256_hex raw_code in
            if actual_code_hash <> info.code_hash then
              Lwt.return (Error "circle code hash mismatch")
            else
              match info.runtime with
              | Octra_core.Circles.Octb ->
                begin
                  let* state = Octra_core.Circle_deploy.source_slots ?snapshot store info in
                  let* checked = Octra_core.Exec_resource.joined (fun () ->
                    match state with
                    | Error why -> Error why
                    | Ok (Some slots) -> Octra_vm.Code_check.decode_program_source
                        ~slots ~view:true ~point_ops:true raw_code
                      |> Result.map_error Octra_vm.Code_check.error_message
                      |> Result.map (fun image -> let code = Octra_vm.Code_check.code image in
                          Octra_vm.Program.extract_methods code, Array.length code)
                    | Ok None -> Octra_vm.Program.methods_checked
                      ~source:(Octra_vm.Program_envelope.is_program raw_code)
                      ~trusted:[] ~point_ops:true raw_code
                    |> Result.map_error Octra_vm.Code_check.error_message
                    |> stored_read origin ~address:circle_id ~view:true ~point_ops:true code_b64 raw_code
                      (fun admitted -> let code = Octra_vm.Code_check.code admitted in
                        Octra_vm.Program.extract_methods code, Array.length code)) () in
                  match checked with
                  | Ok (methods, _) ->
                    Lwt.return (Ok {
                      circle_id;
                      info;
                      has_code = true;
                      code_hash = info.code_hash;
                      code_b64 = None;
                      code_bytes = String.length raw_code;
                      methods = List.map (fun (name, view) ->
                        {name; view; execution = Standard}) methods;
                    })
                  | Error e ->
                    Lwt.return (Error ("invalid circle bytecode: " ^ e))
                end
              | Octra_core.Circles.Wasm ->
                let* wasm_descriptor_result =
                  Octra_core.Circle_wasm_host.describe
                    ~optional:true
                    ~execution_profile:manifest_profile
                    ~float_mode
                    ~inspect_mode
                    ~table_mode
                    code_b64 in
                begin
                  match wasm_descriptor_result with
                  | Error e ->
                    Lwt.return
                      (Error
                         ("invalid circle wasm: "
                          ^ Octra_core.Circle_wasm_host.error_message e))
                  | Ok wasm_descriptor ->
                    begin
                      match methods_of_wasm_descriptor wasm_descriptor with
                      | Error e ->
                        Lwt.return (Error ("invalid circle wasm manifest: " ^ e))
                      | Ok methods ->
                        Lwt.return (Ok {
                          circle_id;
                          info;
                          has_code = true;
                          code_hash = info.code_hash;
                          code_b64 = None;
                          code_bytes = String.length raw_code;
                          methods;
                        })
                    end
                end
          with
          | (Stack_overflow | Out_of_memory | Octra_core.Exec_resource.Unavailable _
             | Octra_core.Exec_resource.Exhausted _) as error -> raise error
          | e ->
            Lwt.return (Error ("invalid circle code: " ^ Printexc.to_string e))
        end
    end

let load
    ?origin
    ?launch
    ?snapshot
    ?(optional = false)
    ?(trusted = [])
    ?(point_ops = false)
    ?(manifest_profile = Octra_core.Circle_wasm_host.Manifest)
    ?(float_mode = Octra_core.Rule_graph.Prior)
    ?(inspect_mode = Octra_core.Rule_graph.Prior)
    ~table_mode
    store
    circle_id =
  let* info_opt = Octra_core.Store_irmin.get_circle_info ?snapshot store circle_id in
  match info_opt with
  | None ->
    Lwt.return
      (Error (Octra_core.Circle_wasm_host.Rejected "circle not found"))
  | Some info ->
    let* code_opt = Octra_core.Store_irmin.get_circle_program_code_b64 ?snapshot store circle_id in
    let loaded_cache = if optional then view_loaded_cache else loaded_cache in
    prune_loaded_cache loaded_cache;
    let cache_key = loaded_cache_key ~float_mode ~inspect_mode ~table_mode ~manifest_profile circle_id info
      ^ ":" ^ Option.fold ~none:"missing"
        ~some:(fun code -> Digestif.SHA256.(digest_string code |> to_hex)) code_opt in
    begin
      match (if info.runtime = Octra_core.Circles.Wasm then Hashtbl.find_opt loaded_cache cache_key else None) with
      | Some entry ->
        let loaded = { entry.loaded with info } in
        Hashtbl.replace
          loaded_cache
          cache_key
          { entry with loaded; updated_at = Unix.gettimeofday () };
        Lwt.return (Ok loaded)
      | None ->
    begin
      match code_opt with
      | None ->
        Lwt.return
          (Error
             (Octra_core.Circle_wasm_host.Rejected
                "circle program not found"))
      | Some code_b64 ->
        begin
          try
            let raw_code = Base64.decode_exn code_b64 in
            let actual_code_hash = Octra_core.Circles.sha256_hex raw_code in
            if actual_code_hash <> info.code_hash then
              Lwt.return
                (Error
                   (Octra_core.Circle_wasm_host.Rejected
                      "circle code hash mismatch"))
            else
              match info.runtime with
              | Octra_core.Circles.Octb ->
                begin
                  let* state = Octra_core.Circle_deploy.source_slots ?snapshot store info in
                  let* checked = Octra_core.Exec_resource.joined ?launch
                    (fun () -> installed_octb state ~view:optional ~point_ops raw_code
                      ~legacy:(fun () -> decode_bytecode ~view:optional ~trusted ~point_ops code_b64
                        |> stored_read origin ~address:circle_id ~view:optional ~point_ops code_b64 raw_code octb)) () in
                  match checked with
                  | Ok admitted ->
                    Lwt.return (Ok {
                      circle_id;
                      info;
                      code = Octb admitted;
                    })
                  | Error e ->
                    Lwt.return
                      (Error
                         (Octra_core.Circle_wasm_host.Rejected
                            ("invalid circle bytecode: " ^ e)))
                end
              | Octra_core.Circles.Wasm ->
                let* wasm_descriptor_result =
                  Octra_core.Circle_wasm_host.describe
                    ~optional
                    ~execution_profile:manifest_profile
                    ~float_mode
                    ~inspect_mode
                    ~table_mode
                    code_b64 in
                begin
                  match wasm_descriptor_result with
                  | Error e ->
                    Lwt.return (Error e)
                  | Ok wasm_descriptor ->
                    begin
                      match methods_of_wasm_descriptor wasm_descriptor with
                      | Error e ->
                        Lwt.return
                          (Error
                             (Octra_core.Circle_wasm_host.Rejected
                                ("invalid circle wasm manifest: " ^ e)))
                      | Ok methods ->
                        begin
                          match
                            Octra_core.Circle_wasm_public_read.declarations_of_manifest
                              wasm_descriptor.manifest
                          with
                          | Error e ->
                            Lwt.return
                              (Error
                                 (Octra_core.Circle_wasm_host.Rejected
                                    ("invalid circle wasm manifest: " ^ e)))
                          | Ok public_reads ->
                            let loaded = {
                              circle_id;
                              info;
                              code =
                                Wasm {
                                  code_b64;
                                  code_raw = raw_code;
                                  exports = wasm_descriptor.exports;
                                  methods;
                                  public_reads;
                                };
                            } in
                            Hashtbl.replace
                              loaded_cache
                              cache_key
                              { loaded; updated_at = Unix.gettimeofday ();
                                bytes = 1024 + (Sys.word_size / 8) * Obj.reachable_words (Obj.repr loaded) };
                            prune_loaded_cache loaded_cache;
                            Lwt.return (Ok loaded)
                        end
                    end
                end
          with
          | (Stack_overflow | Out_of_memory | Octra_core.Exec_resource.Unavailable _
             | Octra_core.Exec_resource.Exhausted _) as error -> raise error
          | e ->
            Lwt.return
              (Error
                 (Octra_core.Circle_wasm_host.Rejected
                    ("invalid circle code: " ^ Printexc.to_string e)))
        end
    end
    end