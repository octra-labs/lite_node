(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module Rpc = Octra_core.Rpc
module Ledger = Octra_core.Ledger
module Store_irmin = Octra_core.Store_irmin
module Store_chaindata = Octra_core.Store_chaindata

type rpc_result = (Yojson.Safe.t, Rpc.rpc_error) result

type view_profile = {
  epoch : int;
  program_bytes : bool;
  program_xcalls : bool;
  archived_image : (address:string -> mode:string -> string -> bool) option;
  wallet_keys : bool;
  slots : bool;
  point_ops : bool;
  math : bool;
  object_cost : bool;
  int_work : Int_work.mode;
  fhe_work : Octra_core.Rule_graph.mode;
  proof_exec : Octra_core.Rule_graph.mode;
  proof_key : Octra_core.Rule_graph.mode;
  wasm_float : Octra_core.Rule_graph.mode;
}

let view_effort_limit =
  Z.to_int (Octra_core.Resource_lanes.default_budget Program).max_ou
let view_params_limit = Octra_core.Tx_payload.standard.message_program_len
let view_circle_effort_limit =
  Z.to_int (Octra_core.Resource_lanes.default_budget Circle_compute).max_ou
let view_byte_limits =
  Option.get (Byte_work.limits ~key_bytes:Bytecode.max_const_len
    ~value_bytes:Program_vm.max_storage_value_len ~copy_bytes:Bytecode.max_const_len
    ~write_bytes:(Octra_core.Resource_lanes.default_budget Program).max_bytes
    ~alloc_bytes:(8 * Bytecode.max_const_len) ~unit_bytes:32)
let max_compile_source_bytes = 1_048_576
let max_compile_total_bytes = 2_097_152
let max_compile_files = 64
let max_compile_path_bytes = 512

let ok_lwt value =
  Lwt.return (Ok value)

let err_lwt err =
  Lwt.return (Error err)

let decode_real_abi = function
  | None ->
    None
  | Some raw ->
    try
      let json = Yojson.Safe.from_string raw in
      if Yojson.Safe.Util.member "functions" json <> `Null then Some json
      else None
    with _ ->
      None

let abi_result addr = function
  | Some abi_json ->
    ok_lwt (`Assoc [
      "address", `String addr;
      "abi", abi_json;
    ])
  | None ->
    err_lwt (Rpc.not_found "program ABI not found")

let derived_abi ~snapshot ~archived ~slots ~trusted ~point_ops ~store ~addr () =
  let open Lwt.Syntax in
  let* methods = Program.methods_async ~snapshot ?archived ~slots ~trusted ~point_ops store addr in
  match methods with
  | None ->
    err_lwt (Rpc.not_found "program not found")
  | Some (methods, count) ->
    let method_list =
      List.map
        (fun (name, view) -> `Assoc ["name", `String name; "view", `Bool view])
        methods
    in
    ok_lwt (`Assoc [
      "address", `String addr;
      "methods", `List method_list;
      "instruction_count", `Int count;
    ])

let program_snapshot ?snapshot ~store ~addr () =
  let open Lwt.Syntax in
  let* view = match snapshot with
    | Some snapshot -> Lwt.return_ok snapshot
    | None -> Store_irmin.capture_read_snapshot store in
  match view with
  | Error _ as error -> Lwt.return error
  | Ok snapshot ->
    let+ meta = Store_irmin.get_program_meta ~snapshot store addr in
    Ok (snapshot, meta)

let current_program_record ?snapshot ~store ~chaindata ~addr () =
  let open Lwt.Syntax in
  let* view = program_snapshot ?snapshot ~store ~addr () in
  match view with
  | Error _ as error -> Lwt.return error
  | Ok (_, None) -> Lwt.return_ok None
  | Ok (snapshot, Some meta) ->
    let code_hash = meta.Store_irmin.code_hash in
    let* committed = Program_record.read ~snapshot ~store ~address:addr ~code_hash () in
    Lwt.return (match committed with
      | Error _ as error -> error
      | Ok (Some record) -> Ok (Some (record, true, snapshot))
      | Ok None -> Store_chaindata.get_program_record chaindata ~address:addr ~code_hash
        |> Result.map (Option.map (fun record -> record, false, snapshot)))

let read_abi ~snapshot ~archived ~slots ~trusted ~point_ops ~store ~chaindata ~addr =
  let open Lwt.Syntax in
  let derive () = derived_abi ~snapshot ~archived ~slots ~trusted ~point_ops ~store ~addr () in
  let* record = current_program_record ~snapshot ~store ~chaindata ~addr () in
  match record with
  | Error reason -> err_lwt (Rpc.err (-32000) reason None)
  | Ok (Some (record, _, _)) ->
    begin
      match decode_real_abi (Some record.Store_chaindata.abi) with
      | Some abi_json -> abi_result addr (Some abi_json)
      | None -> derive ()
    end
  | Ok None -> derive ()

let abi_lock = Lwt_mutex.create ()

let snapshot_profile profile (snapshot : Store_irmin.read_snapshot) =
  if snapshot.epoch_id >= Int64.of_int max_int then
    Error (Rpc.err (-32005) "program snapshot epoch invalid" None)
  else profile ~epoch:(Int64.to_int snapshot.epoch_id + 1)

let abi ~trusted ~profile ~store ~chaindata ~addr =
  let open Lwt.Syntax in
  if Lwt_mutex.is_locked abi_lock then
    err_lwt (Rpc.err 107 "program ABI reader is busy; retry" None)
  else Lwt_mutex.with_lock abi_lock (fun () ->
    let* saved = Store_irmin.capture_read_snapshot store in
    match saved with
    | Error reason -> err_lwt (Rpc.err (-32000) reason None)
    | Ok snapshot ->
      match snapshot_profile profile snapshot with
      | Error error -> err_lwt error
      | Ok mode ->
        let archived = Option.map (fun check -> check ~address:addr) mode.archived_image in
        read_abi ~snapshot ~archived ~slots:mode.slots ~trusted ~point_ops:mode.point_ops ~store ~chaindata ~addr)

let abi_params ~trusted ~profile ~store ~chaindata params =
  match Rpc.require_address params 0 "address" with
  | Error e ->
    err_lwt e
  | Ok addr ->
    abi ~trusted ~profile ~store ~chaindata ~addr

let file_source item =
  match item with
  | `Assoc fields when List.length fields = 2 ->
    begin
      match List.assoc_opt "path" fields, List.assoc_opt "source" fields with
      | Some (`String path), Some (`String source)
        when not (String.equal path "") -> Some (path, source)
      | _ -> None
    end
  | _ ->
    None

let compile_path_char = function
  | 'a'..'z'
  | 'A'..'Z'
  | '0'..'9'
  | '.'
  | '_'
  | '-'
  | '/' -> true
  | _ -> false

let valid_compile_path path =
  let length = String.length path in
  length > 0
  && length <= max_compile_path_bytes
  && path.[0] <> '/'
  && String.for_all compile_path_char path
  && (String.split_on_char '/' path
      |> List.for_all (fun part -> part <> "" && part <> "." && part <> ".."))

let validate_compile_input ?reserved_path source files =
  if String.length source > max_compile_source_bytes then
    Error "program source exceeds compile limit"
  else
    match files with
    | None -> Ok ()
    | Some items when List.length items > max_compile_files ->
      Error "program file count exceeds compile limit"
    | Some items ->
      let paths = Hashtbl.create (List.length items) in
      let rec check total = function
        | [] -> Ok ()
        | item :: rest ->
          begin
            match file_source item with
            | None -> Error "invalid program source file"
            | Some (path, item_source) ->
              let next = total + String.length path + String.length item_source in
              if not (valid_compile_path path) then
                Error "program source path is invalid"
              else if
                match reserved_path with
                | Some value -> String.equal path value
                | None -> false
              then
                Error "program source path is reserved"
              else if Hashtbl.mem paths path then
                Error "program source path is duplicated"
              else if String.length item_source > max_compile_source_bytes then
                Error "program source file exceeds compile limit"
              else if next > max_compile_total_bytes then
                Error "program sources exceed compile limit"
              else begin
                Hashtbl.add paths path ();
                check next rest
              end
          end
      in
      check (String.length source) items

let source_files ?(main = "main.aml") source files_json =
  let files =
    List.filter_map
      (fun item ->
        match file_source item with
        | Some (path, item_source) -> Some (path, `String item_source)
        | None -> None)
      files_json
    |> List.sort (fun (left, _) (right, _) -> String.compare left right)
  in
  `Assoc ((main, `String source) :: files)

let compile_source_with ~single ~multi ?(main = "main.aml") source files_json =
  match files_json with
  | Some files_json ->
    let file_map = Hashtbl.create 16 in
    List.iter
      (fun item ->
        match file_source item with
        | Some (path, item_source) -> Hashtbl.replace file_map path item_source
        | None -> ())
      files_json;
    Hashtbl.replace file_map main source;
    let resolver path = Hashtbl.find_opt file_map path in
    multi resolver main
  | None ->
    single source

let compile_source ?main source files_json =
  compile_source_with ~single:(Oct_compile.compile ~metered:true) ~multi:(Oct_compile.compile_multi ~metered:true)
    ?main source files_json

let compile_historical ?main source files_json =
  compile_source_with ~single:Prior_compile.compile ~multi:Prior_compile.compile_multi
    ?main source files_json

let parse_optional_json raw =
  if String.equal raw "" then []
  else
    try ["verification", Yojson.Safe.from_string raw]
    with _ -> []

let parse_certificate_json raw =
  if String.equal raw "" then []
  else
    try ["certificate", Yojson.Safe.from_string raw]
    with _ -> []

let verified_record_response ~published record =
  let report =
    match record.Store_chaindata.report with
    | Some raw -> parse_optional_json raw
    | None -> []
  in
  let certificate =
    match record.Store_chaindata.certificate with
    | Some raw -> parse_certificate_json raw
    | None -> []
  in
  `Assoc
    ([
       "verified", `Bool true;
       "published", `Bool published;
       "code_hash", `String record.Store_chaindata.code_hash;
     ]
     @ report
     @ certificate)

let aml_result ?(loops = false) ~syntax source =
  match Aml_source.compile ~metered:true ~loops ~syntax source with
  | Error error -> Error error
  | Ok compiled ->
    Ok
      (Oct_compile.source_result ~syntax ~abi:Oct_compile.Source_abi
         ~source_mode:"single"
         ~source_material:source
         compiled)

let aml_multi_result ?(loops = false) ~syntax resolver main_path sources =
  match Aml_source.compile_multi ~program_only:false ~metered:true ~loops ~syntax resolver main_path with
  | Error error -> Error error
  | Ok compiled ->
    Ok
      (Oct_compile.source_result ~syntax ~abi:Oct_compile.Source_abi
         ~source_mode:"multi"
         ~source_material:(Oct_compile.ordered_sources sources)
         compiled)

let aml_source_result ?(loops = false) ?(main = "main.aml") ~syntax source files_json =
  match files_json with
  | None -> aml_result ~loops ~syntax source
  | Some files_json ->
    let file_map = Hashtbl.create 16 in
    List.iter
      (fun item ->
        match file_source item with
        | Some (path, item_source) -> Hashtbl.replace file_map path item_source
        | None -> ())
      files_json;
    Hashtbl.replace file_map main source;
    let resolver path = Hashtbl.find_opt file_map path in
    let sources =
      Hashtbl.fold (fun path body rows -> (path, body) :: rows) file_map []
    in
    aml_multi_result ~loops ~syntax resolver main sources

let compile_assembly_response ~bytecode_b64 ~bytecode_size ~instructions =
  `Assoc [
    "bytecode", `String bytecode_b64;
    "size", `Int bytecode_size;
    "instructions", `Int instructions;
  ]

let compile_result_response ?deploy_payload (result : Oct_compile.compile_result) =
  let executable =
    Option.value result.program_envelope ~default:result.bytecode
  in
  let bytecode_b64 = Base64.encode_exn executable in
  let disasm =
    match Code_check.decode ~view:true result.bytecode with
    | Ok admitted -> Assembler.emit (Code_check.code admitted)
    | Error _ -> ""
  in
  let envelope =
    match result.program_envelope with
    | None -> []
    | Some raw -> ["program_envelope", `String (Base64.encode_exn raw)]
  in
  let package =
    match deploy_payload with
    | None -> []
    | Some raw -> ["deploy_payload", `String (Base64.encode_exn raw)]
  in
  `Assoc ([
    "bytecode", `String bytecode_b64;
    "size", `Int (String.length executable);
    "instructions", `Int result.instructions;
    "abi", `String result.abi_json;
    "version", `String result.version;
    "disasm", `String disasm;
  ] @ envelope @ package @ parse_optional_json result.verification_json
    @ parse_certificate_json result.certificate_json)

let compile_assembly ~source =
  if String.length source > max_compile_source_bytes then
    err_lwt (Rpc.invalid_params "assembly source exceeds compile limit")
  else try
    let instrs = Assembler.parse source in
    match Code_check.of_code instrs with
    | Error error ->
      err_lwt (Rpc.err (-32000) (Code_check.error_message error) None)
    | Ok admitted ->
      let code = Code_check.code admitted in
      let bytecode_raw = Bytecode.encode code in
      ok_lwt (compile_assembly_response
        ~bytecode_b64:(Base64.encode_exn bytecode_raw)
        ~bytecode_size:(String.length bytecode_raw)
        ~instructions:(Array.length code))
  with exn ->
    err_lwt (Rpc.err (-32000)
      (Printf.sprintf "compile error: %s" (Printexc.to_string exn)) None)

let compile_assembly_params params =
  match Rpc.require_string params 0 "source" with
  | Error e ->
    err_lwt e
  | Ok source ->
    compile_assembly ~source

let source_is_program source =
  try
    let ast = Oct_parse.parse source in
    ast.Oct_lang.declaration = Oct_lang.ProgramDecl
  with _ ->
    false

let compile_program_source ?(slots = false) ?(loops = false) ?(compiler = Program_package.Protocol)
    ~point_ops source =
  match
    Program_package.compile_source_fields ~slots ~view:true ~metered:true ~loops ~compiler
      ~point_ops
      ~main:"main.aml"
      ~sources:[Program_package.{ path = "main.aml"; body = source }]
  with
  | Error error ->
    err_lwt
      (Rpc.err
         (-32000)
         (Program_package.error_message error)
         None)
  | Ok compiled ->
    ok_lwt
      (compile_result_response
         ~deploy_payload:compiled.package
         compiled.result)

let compiler_syntax = function
  | Program_package.Protocol -> Oct_gen.Forms
  | Program_package.Source | Program_package.Preview -> Oct_gen.Source

let compile_aml_text ~slots ~compiler ~point_ops ~loops ~program:_ ~source =
  match validate_compile_input source None with
  | Error msg -> err_lwt (Rpc.invalid_params msg)
  | Ok () ->
    if source_is_program source then
      compile_program_source ~slots ~loops ~compiler ~point_ops source
    else
      begin
        match aml_result ~loops ~syntax:(compiler_syntax compiler) source with
        | Error msg -> err_lwt (Rpc.err (-32000) msg None)
        | Ok result -> ok_lwt (compile_result_response result)
      end

let compile_aml_with = compile_aml_text ~slots:false

let compile_aml_request =
  compile_aml_with ~compiler:Program_package.Protocol ~loops:false

let compile_aml ~source =
  compile_aml_request ~point_ops:true ~program:false ~source

let compile_file_map files_json =
  let file_map = Hashtbl.create 16 in
  begin
    match files_json with
    | `List items ->
      List.iter
        (fun item ->
          match file_source item with
          | Some (path, item_source) -> Hashtbl.replace file_map path item_source
          | None -> ())
        items
    | _ ->
      ()
  end;
  file_map

let compile_aml_files ~slots ~compiler ~point_ops ~loops ~json =
  match json with
  | None ->
    err_lwt (Rpc.invalid_params "expected {files, main}")
  | Some obj ->
    let files_json =
      match obj with
      | `Assoc fields ->
        begin
          match List.assoc_opt "files" fields with
          | Some value -> value
          | None -> `Null
        end
      | _ ->
        `Null
    in
    let main_path =
      match obj with
      | `Assoc fields ->
        begin
          match List.assoc_opt "main" fields with
          | Some (`String value) -> value
          | _ -> "main.aml"
        end
      | _ ->
        "main.aml"
    in
    let program_field =
      match obj with
      | `Assoc fields ->
        (match List.assoc_opt "program" fields with
         | None
         | Some (`Bool _) -> Ok ()
         | Some _ -> Error "program must be boolean")
      | _ -> Error "expected object"
    in
    match program_field, validate_compile_input "" (Some (match files_json with
      | `List items -> items
      | _ -> [])) with
    | Error msg, _ -> err_lwt (Rpc.invalid_params msg)
    | _, Error msg -> err_lwt (Rpc.invalid_params msg)
    | Ok (), Ok () ->
      let file_map = compile_file_map files_json in
      let resolver path = Hashtbl.find_opt file_map path in
      if
        match resolver main_path with
        | Some source -> source_is_program source
        | None -> false
      then
        let sources =
          match files_json with
          | `List items ->
            List.filter_map
              (fun item ->
                Option.map
                  (fun (path, body) -> Program_package.{ path; body })
                  (file_source item))
              items
          | _ -> []
        in
        begin
          match Program_package.compile_source_fields ~slots ~view:true ~metered:true ~loops ~compiler ~point_ops ~main:main_path ~sources with
          | Error error ->
            err_lwt
              (Rpc.err
                 (-32000)
                 (Program_package.error_message error)
                 None)
          | Ok compiled ->
            ok_lwt
              (compile_result_response
                 ~deploy_payload:compiled.package
                 compiled.result)
        end
      else
        let sources =
          Hashtbl.fold (fun path body rows -> (path, body) :: rows) file_map []
        in
        begin
          match aml_multi_result ~loops ~syntax:(compiler_syntax compiler) resolver main_path sources with
          | Error msg -> err_lwt (Rpc.err (-32000) msg None)
          | Ok result -> ok_lwt (compile_result_response result)
        end

let compile_aml_multi_with ~compiler ~point_ops ~loops ~json =
  compile_aml_files ~slots:false ~compiler ~point_ops ~loops ~json

let compile_aml_multi_for ~point_ops ~json =
  compile_aml_multi_with ~compiler:Program_package.Protocol ~point_ops ~loops:false ~json

let compile_aml_multi ~json =
  compile_aml_multi_for ~point_ops:true ~json

let compile_aml_params ?(slots = false) ?(compiler = Program_package.Protocol)
    ?(point_ops = true) ?(loops = false) params =
  match Rpc.require_string params 0 "source" with
  | Error e ->
    err_lwt e
  | Ok source ->
    let program =
      match Rpc.param_json params 1 with
      | Some (`Bool value) -> Ok value
      | None -> Ok false
      | Some _ -> Error (Rpc.invalid_params "program must be boolean")
    in
    begin
      match program with
      | Error error -> err_lwt error
      | Ok program -> compile_aml_text ~slots ~compiler ~point_ops ~loops ~program ~source
    end

let compute_address ~bytecode_b64 ~deployer ~nonce =
  try
    let bytecode_raw = Base64.decode_exn bytecode_b64 in
    let address = Program.addr_from_code bytecode_raw deployer nonce in
    ok_lwt (`Assoc [
      "address", `String address;
      "deployer", `String deployer;
      "nonce", `Int nonce;
    ])
  with exn ->
    err_lwt (Rpc.err (-32000)
      (Printf.sprintf "error: %s" (Printexc.to_string exn)) None)

let compute_address_params params =
  match Rpc.require_string params 0 "bytecode_b64",
        Rpc.require_address params 1 "deployer" with
  | Error e, _ | _, Error e ->
    err_lwt e
  | Ok bytecode_b64, Ok deployer ->
    let nonce =
      match Rpc.param_json params 2 with
      | Some (`Int n) -> n
      | _ -> 0
    in
    compute_address ~bytecode_b64 ~deployer ~nonce

let program_row ~ledger ~addr ~code_hash ~version ~owner =
  let balance =
    match Ledger.find_opt ledger addr with
    | Some account -> Z.to_string account.Ledger.balance
    | None -> "0"
  in
  `Assoc [
    "address", `String addr;
    "owner", `String owner;
    "code_hash", `String code_hash;
    "version", `String version;
    "balance", `String balance;
  ]

let program_info ~store ~ledger ~addr =
  let open Lwt.Syntax in
  let* info = Store_irmin.get_program_info store addr in
  match info with
  | Some (_, code_hash, version, owner) ->
    ok_lwt (`Assoc [
      "address", `String addr;
      "version", `String version;
      "code_hash", `String code_hash;
      "balance",
      `String
        (match Ledger.find_opt ledger addr with
        | Some account -> Z.to_string account.Ledger.balance
        | None -> "0");
      "owner", `String owner;
    ])
  | None ->
    err_lwt (Rpc.not_found "contract not found")

let image_work ?(decoded = false) encoded =
  let limit = Z.of_int view_effort_limit in
  let check = Program.load_check ~decoded encoded in
  if Z.gt check limit then None else
  Option.bind (Result.to_option (Base64.decode encoded)) (fun raw ->
    if decoded && Z.gt (Scalar_work.load (String.length raw)) limit then None
    else Option.map (Z.add (if decoded then Z.zero else check)) (Program.image_cost ~decoded raw))

let call_work_info ~rules ~store ~addr =
  let module R = Octra_core.Rule_graph in
  let open Lwt.Syntax in
  let* state = program_snapshot ~store ~addr () in
  match state with
  | Error reason -> err_lwt (Rpc.err (-32005) reason None)
  | Ok (_, None) -> err_lwt (Rpc.not_found "program not found")
  | Ok (snapshot, Some meta) ->
    let profile ~epoch = Result.map_error (fun err -> Rpc.err (-32005) (R.fault_message err) None)
      (Result.bind (R.scalar_work rules ~epoch) (fun mode ->
        Result.map (fun bytes -> mode, bytes = R.Active) (R.program_bytes rules ~epoch))) in
    match snapshot_profile profile snapshot with
    | Error error -> err_lwt error
    | Ok (mode, decoded) ->
      let* cost = if mode = R.Prior then Lwt.return_some Z.zero else
        let* image = Store_irmin.load_bytecode ~snapshot store addr in
        Octra_core.Exec_resource.detach (Option.bind image) (image_work ~decoded) in
      match cost with
      | None -> err_lwt (Rpc.err (-32005) "Program image work unavailable" None)
      | Some work -> ok_lwt (`Assoc ["address", `String addr; "code_hash", `String meta.code_hash;
          "parent_epoch", `Intlit (Int64.to_string snapshot.epoch_id); "ledger_root", `String snapshot.state_root;
          "image_work", `String (Z.to_string work); "vm_floor", `String (string_of_int R.vm_floor)])

let program_info_params ~rules ~store ~ledger params =
  match Rpc.require_address params 0 "address" with
  | Error e ->
    err_lwt e
  | Ok addr when Rpc.param_json params 1 = Some (`String "call_work") ->
    Lwt.protected (Octra_core.Rpc_work.run
      ~busy:(fun () -> err_lwt (Rpc.err (-32005) "Program work reader is busy; retry" None))
      (fun () -> call_work_info ~rules ~store ~addr))
  | Ok addr -> program_info ~store ~ledger ~addr

let token_page_int params index default_value =
  Option.value ~default:default_value (Rpc.param_int params index)

let list_programs ~store ~ledger ~offset ~limit =
  let open Lwt.Syntax in
  let* page = Store_irmin.list_programs_page store ~offset ~limit in
  let* programs =
    Lwt_list.filter_map_s
      (fun addr ->
        let* info = Store_irmin.get_program_info store addr in
        match info with
        | Some (_, code_hash, version, owner) ->
          Lwt.return_some (program_row ~ledger ~addr ~code_hash ~version ~owner)
        | None ->
          Lwt.return_none)
      page.addresses
  in
  ok_lwt (`Assoc [
    "contracts", `List programs;
    "count", `Int (List.length programs);
    "offset", `Int offset;
    "limit", `Int limit;
    "next_offset",
      (if page.more then `Int (offset + List.length programs) else `Null);
    "more", `Bool page.more;
  ])

let list_programs_params ~store ~ledger params =
  let offset = token_page_int params 0 0 in
  let limit = token_page_int params 1 Token_rpc_policy.max_page_rows in
  if offset < 0 || offset > Token_rpc_policy.max_scan_programs then
    err_lwt (Rpc.invalid_params "program offset outside read limit")
  else if limit <= 0 || limit > Token_rpc_policy.max_page_rows then
    err_lwt (Rpc.invalid_params "program page size outside read limit")
  else
    list_programs ~store ~ledger ~offset ~limit

let max_storage_display_len = 4096

let storage_read_limit = function
  | Some (`String "full") ->
    Program_vm.max_storage_value_len
  | Some (`String value) ->
    begin
      try min Program_vm.max_storage_value_len (max 0 (int_of_string value))
      with _ -> max_storage_display_len
    end
  | Some (`Int value) ->
    min Program_vm.max_storage_value_len (max 0 value)
  | _ ->
    max_storage_display_len

let storage_visible ~limit value =
  if String.length value > limit then String.sub value 0 limit else value

let storage_value ~key ~value ~limit =
  let size = String.length value in
  `Assoc [
    "key", `String key;
    "value", `String (storage_visible ~limit value);
    "size", `Int size;
    "truncated", `Bool (size > limit);
    "limit", `Int limit;
  ]

let storage_missing ~key =
  `Assoc [
    "key", `String key;
    "value", `Null;
    "size", `Int 0;
    "truncated", `Bool false;
  ]

let program_storage ~store ~addr ~key ~limit_json =
  let open Lwt.Syntax in
  let limit = storage_read_limit limit_json in
  let* value = Store_irmin.read_program_storage_key store addr key in
  match value with
  | Some value ->
    ok_lwt (storage_value ~key ~value ~limit)
  | None ->
    ok_lwt (storage_missing ~key)

let program_storage_params ~store params =
  match Rpc.require_address params 0 "address",
        Rpc.require_string params 1 "key" with
  | Error e, _ | _, Error e ->
    err_lwt e
  | Ok addr, Ok key ->
    program_storage
      ~store
      ~addr
      ~key
      ~limit_json:(Rpc.param_json params 2)

let program_storage_dump_params ~store:_ _params =
  err_lwt
    (Rpc.err
       (-32601)
       "program storage dump is disabled; query explicit keys"
       None)

let program_bytecode ~store ~addr =
  let open Lwt.Syntax in
  let* bytecode = Store_irmin.load_bytecode store addr in
  match bytecode with
  | Some bytecode_b64 ->
    let* info = Store_irmin.get_program_info store addr in
    let code_hash =
      match info with
      | Some (_, hash, _, _) -> hash
      | None -> ""
    in
    ok_lwt (`Assoc [
      "address", `String addr;
      "bytecode", `String bytecode_b64;
      "code_hash", `String code_hash;
      "size", `Int (String.length bytecode_b64);
    ])
  | None ->
    err_lwt (Rpc.not_found "bytecode not found for address")

let program_bytecode_params ~store params =
  match Rpc.require_address params 0 "address" with
  | Error e ->
    err_lwt e
  | Ok addr ->
    program_bytecode ~store ~addr

let token_actor_error = function
  | Token_rpc_actor.Busy ->
    Rpc.err (-32005) "Program token read busy" None
  | Token_rpc_actor.Stopped ->
    Rpc.service_unavailable
  | Token_rpc_actor.Read_failed ->
    Rpc.err (-32000) "Program token read failed" None

let tokens_by_address_params ~actor params =
  match Rpc.require_address params 0 "address" with
  | Error e -> err_lwt e
  | Ok holder ->
    let offset = token_page_int params 1 0 in
    let limit =
      token_page_int params 2 Token_rpc_policy.max_page_rows
    in
    if offset < 0 || offset > Token_rpc_policy.max_scan_programs then
      err_lwt (Rpc.invalid_params "token offset outside read limit")
    else if limit <= 0 || limit > Token_rpc_policy.max_page_rows then
      err_lwt (Rpc.invalid_params "token page size outside read limit")
    else
      let open Lwt.Syntax in
      let* result = Token_rpc_actor.query actor ~holder ~offset ~limit in
      match result with
      | Ok payload -> ok_lwt payload
      | Error error -> err_lwt (token_actor_error error)

let verify_active = ref false

let run_verify handler =
  if !verify_active then
    Lwt.return_error
      (Rpc.err (-32005) "Program verification busy" None)
  else begin
    verify_active := true;
    Lwt.finalize
      (fun () -> Octra_core.Rpc_work.run
        ~busy:(fun () -> Lwt.return_error (Rpc.err (-32005) "Program verification busy" None))
        handler)
      (fun () ->
        verify_active := false;
        Lwt.return_unit)
    |> Lwt.protected
  end

let verify_compilation ~slots ~main ~meta ~source ~files_json =
  let files = Program_package.{path = main; body = source} ::
    (Option.value files_json ~default:[] |> List.filter_map (fun item ->
      Option.map (fun (path, body) -> Program_package.{path; body}) (file_source item))) in
  let scope = Program_record.scope_check ~metered:true ~main ~files in
  let checked rows = List.filter (fun (_, result) ->
    Program_record.scope_matches scope result.Oct_compile.bytecode) rows in
  match meta with
  | Some meta when String.equal meta.Store_irmin.check "source" ->
    let sources =
      Program_package.{ path = main; body = source }
      ::
      (Option.value files_json ~default:[]
       |> List.filter_map (fun item ->
         match file_source item with
         | Some (path, body) ->
           Some Program_package.{ path; body }
         | None -> None))
    in
    let compile = Program_package.compile_source_fields ~slots ~view:true ~metered:true ~loops:false in
    let current = compile ~compiler:Program_package.Protocol ~point_ops:true ~main ~sources in
    let source_result = compile ~compiler:Program_package.Source
      ~point_ops:true ~main ~sources in
    let preview = compile ~compiler:Program_package.Preview
      ~point_ops:true ~main ~sources in
    let prior = Program_package.compile_sources_in ~view:true ~metered:false ~loops:false
      ~compiler:Program_package.Protocol ~point_ops:false
      ~main ~sources in
    let scoped = List.map (fun compiler ->
      Program_package.compile_source_fields ~slots ~view:true ~metered:true ~loops:true ~compiler ~point_ops:true ~main ~sources)
      [Program_package.Protocol; Program_package.Source; Program_package.Preview] in
    let results = List.filter_map (function
      | Ok (compiled : Program_package.compiled) ->
        Some (compiled.envelope, compiled.result)
      | Error _ -> None
    ) ([current; prior; source_result; preview] @ scoped) |> checked in
    begin
      match results, current with
      | [], Error error -> Error (Program_package.error_message error)
      | _ -> Ok results
    end
  | Some _
  | None ->
    let current = aml_source_result ~main ~syntax:Oct_gen.Source source files_json in
    let forms = aml_source_result ~main ~syntax:Oct_gen.Forms source files_json in
    let scoped = aml_source_result ~loops:true ~main ~syntax:Oct_gen.Source source files_json in
    let scoped_forms = aml_source_result ~loops:true ~main ~syntax:Oct_gen.Forms source files_json in
    let prior = compile_source ~main source files_json in
    let historical = compile_historical ~main source files_json in
    let results =
      List.filter_map (function
        | Ok result -> Some (result.Oct_compile.bytecode, result)
        | Error _ -> None) [current; forms; scoped; scoped_forms]
    in
    let results = List.fold_left (fun rows result ->
      match result.Oct_compile.error with
      | None when not (List.exists (fun (code, _) -> code = result.bytecode) rows) ->
        rows @ [result.bytecode, result]
      | None | Some _ -> rows) results [prior; historical] in
    let envelopes = List.filter_map (fun (_, result) ->
      let checked = Oct_compile.emit_program result in
      Option.map (fun code -> code, checked) checked.program_envelope) results in
    let archived = Prior_compile.emit_program historical in
    let results = checked (results @ envelopes @
      (Option.fold ~none:[] ~some:(fun code -> [code, archived]) archived.program_envelope)) in
    begin
      match results, current, prior.error with
      | _ :: _, _, _ -> Ok results
      | [], Error msg, _ -> Error msg
      | [], Ok _, Some msg -> Error msg
      | [], Ok _, None -> Error "compiler result is absent"
    end

let run_verify_worker handler =
  Lwt.catch
    (fun () -> Octra_core.Exec_resource.detach handler ())
    (function
      | Octra_core.Exec_resource.Unavailable Memory ->
        Lwt.return_error "compiler resources unavailable"
      | Lwt.Canceled as error -> Lwt.fail error
      | Octra_core.Exec_resource.Unavailable Stack ->
        Lwt.return_error "compiler complexity limit exceeded"
      | _ -> Lwt.return_error "compiler failed")

let compile_record ~slots ~main ~meta ~source ~files_json ~stored =
  let files_json = if main = "main.aml" && files_json = Some [] then None else files_json in
  let executable code =
    if Program_envelope.is_program code then
      Result.bind (Program_envelope.decode code
        |> Result.map_error Program_envelope.error_message) (fun value ->
        Program_attestation.payload ~key_id:"source-check" value.Program_envelope.cert
        |> Result.map (fun certificate -> value.code, Some certificate)
        |> Result.map_error Program_attestation.error_message)
    else Ok (code, None) in
  let ( let* ) = Result.bind in
  let* stored_code = executable stored in
  match verify_compilation ~slots ~main ~meta ~source ~files_json with
  | Error reason -> Error ("compile error: " ^ reason)
  | Ok compilations ->
    let hash code = Digestif.SHA256.(digest_string code |> to_hex) in
    let stored_hash = hash stored in
    let matching = match List.find_opt (fun (code, _) -> code = stored) compilations with
      | Some _ as exact -> exact
      | None when Option.fold ~none:false
          ~some:(fun meta -> meta.Store_irmin.check = "source") meta -> None
      | None -> List.find_opt (fun (code, _) -> executable code = Ok stored_code) compilations in
    match matching with
    | None ->
      let compiled_hash = match compilations with
        | (code, _) :: _ -> String.sub (hash code) 0 16
        | [] -> "" in
      Error (Printf.sprintf "bytecode mismatch: stored=%s compiled=%s"
        (String.sub stored_hash 0 16) compiled_hash)
    | Some (_, result) ->
      let files = Program_package.{path = main; body = source} ::
        (Option.value files_json ~default:[] |> List.filter_map (fun file ->
          Option.map (fun (path, body) -> Program_package.{path; body}) (file_source file))) in
      let* files = Program_package.normalize ~main files
        |> Result.map_error Program_package.error_message in
      let source = Program_record.source_text ~main files in
      Ok (Program_record.make ~source ~code:stored result)

let publication ~slots ~main ~source ~files_json ~meta ~stored record =
  let files = Program_package.{path = main; body = source} ::
    (Option.value files_json ~default:[] |> List.filter_map (fun file ->
      Option.map (fun (path, body) -> Program_package.{path; body}) (file_source file))) in
  match Program_package.normalize ~main files with
  | Error _ -> None
  | Ok files ->
    List.find_map (fun (compiler, loops) ->
      let sources = Program_record.{main; files; compiler; loops} in
      let metered = compiler <> "historical" && compiler <> "package_historical" in
      match Program_record.verify ~slots ~view:true ~metered sources ~exact:(meta.Store_irmin.check = "source") ~stored with
      | Ok checked when Program_record.matches_verification record checked -> Some sources
      | Ok _ | Error _ -> None) Program_record.profiles

let source_snapshot ~rules ~store ~addr =
  let open Lwt.Syntax in
  let mode ~epoch =
    let module R = Octra_core.Rule_graph in
    let ( let* ) = Result.bind in
    let* slots = R.program_slots rules ~epoch ~stamp:Source_stamp.id in
    let* inputs = R.program_inputs rules ~epoch in
    let* scalar = R.scalar_work rules ~epoch in
    Ok (slots = R.Active, inputs, scalar) in
  let+ view = program_snapshot ~store ~addr () in
  let ( let* ) = Result.bind in
  let* snapshot, meta = Result.map_error (fun reason -> Rpc.err (-32005) reason None) view in
  let* slots, inputs, scalar = snapshot_profile (fun ~epoch ->
    mode ~epoch |> Result.map_error (fun fault ->
      Rpc.err (-32005) (Octra_core.Rule_graph.fault_message fault) None)) snapshot in
  Ok (snapshot, meta, slots, inputs, scalar)

let publication_fields ~mode ~scalar ~encoded_bytes ~addr record sources =
  match sources with
  | None -> []
  | Some sources when mode = Octra_core.Rule_graph.Active
      && (sources.Program_record.compiler = "historical"
        || sources.compiler = "package_historical") -> []
  | Some sources ->
    let storage = Z.max (Program_record.source_fee sources) (Program_record.fee record) in
    let price = if scalar = Octra_core.Rule_graph.Active then
      Option.map (Z.max storage) (Program_record.work_fee sources ~encoded_bytes)
      else Some storage in
    match price with
    | None -> []
    | Some fee -> ["publication", `Assoc [
      "requires_rule", `String "program_records";
      "op_type", `String "upgrade";
      "to", `String addr;
      "amount", `String "0";
      "ou", `String (Z.to_string fee);
      "message", `String (Program_upgrade.source_message ~expected_code_hash:record.Store_chaindata.code_hash);
      "encrypted_data", `String (Base64.encode_exn
        (Program_record.encode_sources sources));
    ]]

let publication_response ~rules ~slots ~kind ~encoded_bytes ~store ~addr ~record ~sources ~committed saved =
  let open Lwt.Syntax in
  let* published = saved in
  match published with
  | Error Store_chaindata.Program_record_conflict ->
    err_lwt (Rpc.err (-32000) "program record differs"
      (Some (`Assoc ["reason", `String "record_conflict"])))
  | Error (Store_chaindata.Program_record_store_error reason) ->
    err_lwt (Rpc.err (-32000) reason None)
  | Ok published ->
    let* current = source_snapshot ~rules ~store ~addr in
    begin match current with
    | Error error -> err_lwt error
    | Ok (_, Some meta, current, mode, scalar) when current = slots && meta.check = kind
        && meta.code_hash = record.Store_chaindata.code_hash ->
      let fields = match verified_record_response ~published record with
        | `Assoc fields -> fields
        | _ -> assert false in
      ok_lwt (`Assoc (("committed", `Bool committed) ::
        fields @ publication_fields ~mode ~scalar ~encoded_bytes ~addr record sources))
    | Ok _ -> err_lwt (Rpc.err (-32005) "program changed during verification" None)
    end

let verify_request ~rules ~main ~store ~chaindata ~addr ~source ~files_json =
  let open Lwt.Syntax in
  match validate_compile_input ~reserved_path:main source files_json with
  | Error msg -> err_lwt (Rpc.invalid_params msg)
  | Ok () ->
    let* view = source_snapshot ~rules ~store ~addr in
    match view with
    | Error error -> err_lwt error
    | Ok (_, None, _, _, _) -> err_lwt (Rpc.not_found "program not found")
    | Ok (snapshot, Some meta, slots, _, _) ->
    let* stored_b64 =
      Store_irmin.load_bytecode ~snapshot store addr
    in
    match stored_b64 with
    | None ->
      err_lwt (Rpc.not_found "contract not found or no bytecode")
    | Some b64 ->
      let stored =
        match Base64.decode b64 with
        | Ok raw when String.equal (Base64.encode_exn raw) b64 -> Ok raw
        | Ok _
        | Error _ -> Error "stored Program encoding is invalid"
      in
      match stored with
      | Error msg -> err_lwt (Rpc.err (-32000) msg None)
      | Ok stored ->
        let* compilation =
          run_verify_worker (fun () ->
            compile_record ~slots ~main ~meta:(Some meta) ~source ~files_json ~stored
            |> Result.map (fun record -> record,
              publication ~slots ~main ~source ~files_json ~meta ~stored record))
        in
        match compilation with
        | Error msg ->
          err_lwt (Rpc.err (-32000) msg None)
        | Ok (record, publication) ->
          let* current = source_snapshot ~rules ~store ~addr in
          begin match current with
          | Ok (snapshot, Some current, mode, _, _) when mode = slots && current.check = meta.check
              && String.equal current.code_hash record.code_hash ->
            let* saved = Program_record.read ~snapshot ~store ~address:addr
              ~code_hash:meta.code_hash () in
            begin match saved with
            | Error reason -> err_lwt (Rpc.err (-32000) reason None)
            | Ok saved ->
              let committed = Option.fold ~none:false
                ~some:(Program_record.matches_verification record) saved in
              let published =
                if committed then Lwt.return_ok true
                else if saved <> None || meta.check <> "source" then Lwt.return_ok false
                else
                  let+ result = Octra_core.Exec_resource.detach (fun () ->
                    Store_chaindata.save_program_record chaindata addr record) () in
                  Result.map (fun _ -> true) result in
              publication_response ~rules ~slots ~kind:meta.check ~encoded_bytes:(String.length b64) ~store ~addr ~record
                ~sources:publication ~committed published
            end
          | Ok (_, Some _, _, _, _) -> err_lwt (Rpc.err (-32000) "program changed during verification" None)
          | Ok (_, None, _, _, _) -> err_lwt (Rpc.not_found "program not found")
          | Error error -> err_lwt error
          end

let verify ~rules ~store ~chaindata ~addr ~source ~files_json =
  run_verify (fun () ->
    verify_request ~rules ~main:"main.aml" ~store ~chaindata ~addr ~source ~files_json)

let verify_input params =
  let invalid message = Error (Rpc.invalid_params message) in
  match Rpc.param_json params 1 with
  | Some (`String source) ->
    begin
      match Rpc.param_json params 2 with
      | None -> Ok ("main.aml", source, None)
      | Some (`List files) -> Ok ("main.aml", source, Some files)
      | Some _ -> invalid "program files must be an array"
    end
  | Some (`Assoc fields) ->
    begin
      match List.assoc_opt "main" fields, List.assoc_opt "files" fields with
      | Some (`String main), Some (`List files)
        when List.length fields = 2 && valid_compile_path main ->
        begin
          match validate_compile_input "" (Some files) with
          | Error message -> invalid message
          | Ok () ->
            let sources = List.filter_map file_source files in
            begin
              match List.assoc_opt main sources with
              | None -> invalid "program main source is missing"
              | Some source ->
                let imports = List.filter (fun file ->
                  match file_source file with
                  | Some (path, _) -> not (String.equal path main)
                  | None -> false) files in
                Ok (main, source, Some imports)
            end
        end
      | _ -> invalid "expected {main, files} with a valid program main path"
    end
  | _ -> invalid "expected source string or {main, files}"

let verify_params ~rules ~store ~chaindata params =
  match Rpc.require_address params 0 "address", verify_input params with
  | Error e, _ | _, Error e ->
    err_lwt e
  | Ok addr, Ok (main, source, files_json) ->
    run_verify (fun () ->
      verify_request ~rules ~main ~store ~chaindata ~addr ~source ~files_json)

let source_meta_fields ~verification ~certificate =
  let verification_fields =
    match verification with
    | Some raw ->
      begin
        try ["verification", Yojson.Safe.from_string raw]
        with _ -> []
      end
    | None ->
      []
  in
  let certificate_fields =
    match certificate with
    | Some raw ->
      begin
        try ["certificate", Yojson.Safe.from_string raw]
        with _ -> []
      end
    | None ->
      []
  in
  verification_fields @ certificate_fields

let source_response source meta_fields =
  match source with
  | None ->
    `Assoc (["source", `Null] @ meta_fields)
  | Some raw ->
    try
      match Yojson.Safe.from_string raw with
      | `Assoc fields when
          (match List.assoc_opt "files" fields with
           | Some (`Assoc _) -> true
           | _ -> false) ->
        begin
          match List.assoc_opt "main" fields, List.assoc_opt "files" fields with
          | Some (`String main), Some (`Assoc files) ->
            begin
              match List.assoc_opt main files with
              | Some (`String source) ->
                `Assoc (["source", `String source; "main", `String main;
                  "files", `Assoc files] @ meta_fields)
              | _ -> `Assoc (["source", `Null] @ meta_fields)
            end
          | _ -> `Assoc (["source", `Null] @ meta_fields)
        end
      | `Assoc files ->
        let main =
          match List.assoc_opt "main.aml" files with
          | Some (`String value) -> value
          | _ -> raw
        in
        `Assoc ([
          "source", `String main;
          "files", `Assoc files;
        ] @ meta_fields)
      | _ ->
        `Assoc (["source", `String raw] @ meta_fields)
    with _ ->
      `Assoc (["source", `String raw] @ meta_fields)

let source_reader = Source_read.create ()

let source ~store ~chaindata ~addr =
  let open Lwt.Syntax in
  let* record = current_program_record ~store ~chaindata ~addr () in
  match record with
  | Error reason -> err_lwt (Rpc.err (-32000) reason None)
  | Ok (Some (record, committed, snapshot)) ->
    let* stored = Store_irmin.load_bytecode ~snapshot store addr in
    let* checked = Source_read.query source_reader {stored; record} in
    begin match checked with
    | Source_read.Different | Source_read.Pending ->
      let fields = match source_response (Some record.source) [
        "verified", `Bool false;
        "verification_status", `String (if checked = Source_read.Pending then "pending" else "scope_unproven");
        "code_hash", `String record.code_hash;
      ] with
      | `Assoc fields -> fields
      | _ -> assert false in
      ok_lwt (`Assoc (("committed", `Bool committed) :: fields))
    | Source_read.Failed -> err_lwt (Rpc.err (-32000) "program source check unavailable" None)
    | Source_read.Checked ->
    let meta_fields =
      source_meta_fields
        ~verification:record.Store_chaindata.report
        ~certificate:record.certificate
    in
    let fields = match source_response (Some record.source) meta_fields with
      | `Assoc fields -> fields
      | _ -> assert false in
    ok_lwt (`Assoc (("committed", `Bool committed) :: fields))
    end
  | Ok None -> ok_lwt (source_response None [])

let source_params ~store ~chaindata params =
  match Rpc.require_address params 0 "address" with
  | Error e ->
    err_lwt e
  | Ok addr ->
    source ~store ~chaindata ~addr

let receipt ~chaindata ~tx_hash =
  match Store_chaindata.get_program_receipt_raw chaindata ~tx_hash with
  | Some raw ->
    begin
      try ok_lwt (Yojson.Safe.from_string raw)
      with _ -> ok_lwt (`String raw)
    end
  | None ->
    err_lwt (Rpc.not_found "receipt not found")

let receipt_params ~chaindata params =
  match Rpc.require_hash params 0 "hash" with
  | Error e ->
    err_lwt e
  | Ok tx_hash ->
    receipt ~chaindata ~tx_hash

let view_fhe_capability_gate () =
  let verifier_available = ref true in
  function
    | Program_vm.Fhe_verify_zero_cap
    | Program_vm.Fhe_verify_range_cap
    | Program_vm.Fhe_verify_bound_cap ->
      if !verifier_available then begin
        verifier_available := false;
        true
      end else
        false
    | _ ->
      true

let view_active = ref false
let view_seconds = 10.

let view_clock () =
  let active = Atomic.make true in
  let deadline = Octra_core.Pvac_verify_worker.monotonic_seconds () +. view_seconds in
  let running () =
    Atomic.get active
    && Octra_core.Pvac_verify_worker.monotonic_seconds () < deadline
  in
  running, (fun () -> Atomic.set active false)

let run_view ?(seconds = view_seconds) ?clock ?(stop = Fun.id) handler =
  if !view_active then
    Lwt.return_error
      (Rpc.err (-32005) "Program view busy" None)
  else begin
    view_active := true;
    let work = Lwt.finalize
      (fun () ->
        Lwt.catch
          (fun () -> Octra_core.Exec_resource.select ?clock ~limit:seconds ~running:(fun () -> true) (fun () ->
            Octra_core.Exec_resource.run ~hash:"program-view" (fun () ->
              Octra_core.Exec_resource.protect handler ()))
            |> Lwt.map (Octra_core.Exec_resource.protect (fun value -> Ok value)))
          (function
            | Octra_core.Exec_resource.Unavailable _ | Octra_core.Exec_resource.Exhausted _
            | Out_of_memory | Stack_overflow ->
              Lwt.return_error (Rpc.err (-32005) "Program view resources unavailable" None)
            | error -> Lwt.fail error))
      (fun () ->
        view_active := false;
        Lwt.return_unit)
    in
    let timer =
      let open Lwt.Syntax in
      let* () = Lwt_unix.sleep seconds in
      stop ();
      Lwt.return_error (Rpc.err (-32005) "Program view time limit exceeded" None)
    in
    let response = Lwt.pick [work; timer] in
    Lwt.on_cancel response stop;
    response
  end

let view_profile rules ~epoch =
  let module R = Octra_core.Rule_graph in
  let ( let* ) = Result.bind in
  let* standard = R.standard rules ~epoch in
  let* math = R.math rules ~epoch in
  let* object_cost = R.object_cost rules ~epoch in
  let* fhe_work = R.fhe_work rules ~epoch in
  let* proof_exec = R.proof_exec rules ~epoch in
  let* proof_key = R.proof_key rules ~epoch in
  let* wasm_float = R.wasm_float rules ~epoch in
  let* slots = R.program_slots rules ~epoch ~stamp:Source_stamp.id in
  let* archived_image = R.archived_reader rules ~epoch in
  let* bytes = R.program_bytes rules ~epoch in
  let* calls = R.program_xcalls rules ~epoch in
  Ok {
    epoch;
    program_bytes = bytes = R.Active;
    program_xcalls = calls = R.Active;
    archived_image;
    slots = slots = R.Active;
    wallet_keys = Octra_core.Wallet_material.vm_keys rules ~epoch;
    point_ops = standard = R.Active;
    math = math = R.Active;
    object_cost = object_cost = R.Active;
    int_work = if standard = R.Active then Int_work.Active else Int_work.Prior;
    fhe_work;
    proof_exec;
    proof_key;
    wasm_float;
  }

let make_view_ctx ?snapshot ?running ~trusted ~profile ~store ~ledger ~get_fhe_pubkey () =
  let get_balance addr =
    match snapshot with
    | Some snapshot -> Program.run_s (Store_irmin.get_balance ~snapshot store addr)
    | None ->
      match Ledger.find_opt ledger addr with
      | Some account -> account.Ledger.balance
      | None -> Z.zero
  in
  let get_fhe_pubkey addr =
    match snapshot with
    | None when not profile.wallet_keys -> get_fhe_pubkey addr
    | _ when profile.wallet_keys ->
      Program.run_s (Program_vm.stored_key ?snapshot store addr)
    | Some _ | None ->
      Program.run_s (Store_irmin.get_pvac_pubkey ?snapshot ~registered:true store addr)
      |> Option.map (fun bytes -> Program_vm.Key_bytes bytes)
  in
  let call_result result =
    match Program.exec_result_to_result result with
    | Ok value ->
      Ok {
        Program_vm.return_value = value;
        effort_used = result.Program.effort_used;
        events = result.Program.events;
      }
    | Error error -> Error error
  in
  let allow_fhe_capability = view_fhe_capability_gate () in
  let argument = match profile.proof_exec with
    | Octra_core.Rule_graph.Prior -> Receipt_view.call_arg_json
    | Octra_core.Rule_graph.Active -> Receipt_view.nested_call_arg_json ~typed:true in
  let rec view_ctx = {
    Program_vm.default_ctx with
    get_balance;
    get_fhe_pubkey;
    allow_fhe_capability;
    int_work = profile.int_work;
    scalar_work = true;
    program_bytes = profile.program_bytes;
    program_xcalls = profile.program_xcalls;
    archived_image = profile.archived_image;
    slots = profile.slots;
    wallet_keys = profile.wallet_keys;
    byte_work = Some (Byte_work.create view_byte_limits);
    fhe_work = profile.fhe_work;
    proof_exec = profile.proof_exec;
    proof_key = profile.proof_key;
    wasm_float = profile.wasm_float;
    fhe_memory = Some (Fhe_memory.create ());
    point_ops = profile.point_ops;
    math = profile.math;
    object_cost = profile.object_cost;
    current_epoch = profile.epoch;
    tree_hash = Option.fold ~none:""
      ~some:(fun snapshot -> snapshot.Store_irmin.state_root) snapshot;
    do_transfer = (fun _ _ _ -> false);
    deploy_contract = (fun _ _ _ _ _ -> Error "deploy in view context");
    call_contract = (fun caller target method_name args scope ->
      let params = List.map argument args in
      let result =
        Program.execute_view_call
          ?snapshot
          ?running
          ~trusted
          ~ctx:{view_ctx with fhe_memory = scope.memory}
          ~depth:scope.depth
          ~limit:(Option.fold ~none:view_effort_limit ~some:(min view_effort_limit) scope.limit)
          store
          target
          method_name
          params
          caller
      in
      call_result result);
    call_async = (fun caller target method_name args scope ->
      let params = List.map argument args in
      Program.view_async ?snapshot ?running ~trusted
        ~ctx:{view_ctx with fhe_memory = scope.memory}
        ~depth:scope.depth
        ~limit:(Option.fold ~none:view_effort_limit ~some:(min view_effort_limit) scope.limit)
        store target method_name params caller
      |> Lwt.map (Octra_core.Exec_resource.protect call_result));
  } in
  view_ctx

let view_storage_key_limit = 64
let view_storage_value_limit = 4096

let call_result ?snapshot ~store ~addr ~include_storage ~storage_json value =
  let ( let* ) work next = Lwt.bind work (Octra_core.Exec_resource.protect next) in
  if include_storage then
    let* page =
      Store_irmin.list_program_storage_page
        ?snapshot
        store
        addr
        ~limit:view_storage_key_limit
        ~value_limit:view_storage_value_limit
    in
    ok_lwt (`Assoc [
      "result", value;
      "storage", storage_json page.entries;
      "storage_more", `Bool page.more;
      "storage_limit", `Int view_storage_key_limit;
    ])
  else
    ok_lwt (`Assoc ["result", value])

let call ~trusted ~profile ~store ~ledger ~get_fhe_pubkey ~storage_json
    ~addr ~method_name ~call_params ~caller_addr ~include_storage =
  if String.length (Yojson.Safe.to_string (`List call_params)) > view_params_limit then
    err_lwt (Rpc.invalid_params "program view params exceed limit")
  else
  let ( let* ) work next = Lwt.bind work (Octra_core.Exec_resource.protect next) in
  let running, stop = view_clock () in
  let* executed =
    run_view ~stop (fun () ->
      let* snapshot = Store_irmin.capture_read_snapshot store in
      match snapshot with
      | Error _ -> err_lwt (Rpc.err (-32005) "program snapshot unavailable" None)
      | Ok snapshot ->
        match snapshot_profile profile snapshot with
        | Error error -> err_lwt error
        | Ok profile ->
          let view_ctx = make_view_ctx ~snapshot ~trusted ~profile ~running
            ~store ~ledger ~get_fhe_pubkey () in
          let* result = Program.view_async
            ~snapshot
            ~running
            ~trusted
            ~ctx:view_ctx
            ~limit:view_effort_limit
            store
            addr
            method_name
            call_params
            caller_addr in
          if result.Program.success then
            call_result ~snapshot ~store ~addr ~include_storage ~storage_json
              (Receipt_view.return_json result.return_value)
          else
            err_lwt (Rpc.err (-32000) (Receipt_view.view_error result.error) None))
  in
  Lwt.return (Result.join executed)

let call_params ~trusted ~profile ~store ~ledger ~get_fhe_pubkey ~storage_json params =
  match Rpc.require_address params 0 "address",
        Rpc.require_string params 1 "method" with
  | Error e, _ | _, Error e ->
    err_lwt e
  | Ok addr, Ok method_name ->
    let view_call =
      Call_plan.plan_readonly_call
        ~method_name
        ~params:(Rpc.param_json params 2)
        ~caller_addr:(Rpc.param_string params 3)
        ~include_storage:(Rpc.param_json params 4)
    in
    call
      ~trusted
      ~profile
      ~store
      ~ledger
      ~get_fhe_pubkey
      ~storage_json
      ~addr
      ~method_name:view_call.readonly_method_name
      ~call_params:view_call.readonly_params
      ~caller_addr:view_call.readonly_caller_addr
      ~include_storage:view_call.readonly_include_storage