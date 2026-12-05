(* SPDX-License-Identifier: BSD-3-Clause *)
(* Copyright (c) 2023-2026 Octra Labs <dev@octra.org> *)

module V = Octra_vm
module Flow = V.Program_type_flow
module Vm = V.Program_vm
module C = V.Program
module J = Yojson.Safe.Util
module P = V.Program_journal

type origin = Package | Binary | Installed

type t = {
  origin : origin;
  target : string;
  name : string;
  inputs : Flow.kind list;
  output : Flow.kind;
  effects : string list;
  encoded : string;
  hash : string;
  code : Vm.instr array;
  profile : V.Code_check.profile;
  package_work : Z.t;
  cost : Z.t;
}

let require yes reason = if not yes then failwith reason

let kind s = match Flow.kind_of_name s with
  | Some (Flow.Unknown | Cipher | PubKey) | None -> failwith "method signature differs or is unsupported"
  | Some k -> k

let journal_effects = V.Program_policy.capability_effects Flow.Stored_call

let storage_effects = ["storage_read"; "storage_write"; "emit"; "call"]

let image_load encoded =
  let n = String.length encoded in
  let padding = if String.ends_with ~suffix:"==" encoded then 2
    else if String.ends_with ~suffix:"=" encoded then 1 else 0 in
  V.Scalar_work.load (max 0 (3 * (n / 4) - padding))

let method_effects facts code name inputs =
  let entry = Option.bind (C.extract_method_target code name) (fun pc ->
    List.find_opt (fun (item : Flow.entry) -> item.target = pc) facts.Flow.entries) in
  let entry = match entry with Some item -> item | None -> failwith "checked entry absent" in
  require (C.entry_kinds facts entry.target = inputs) "checked input types differ";
  List.filter (function "memory_read" | "memory_write" -> false | _ -> true) entry.effects

let method_at ~compiler ~target ~name ~allowed ~limit ~package expected =
  try
    require (Octra_core.Crypto.is_octra_address target) "invalid target address";
    require (List.for_all (fun effect -> List.mem effect journal_effects) allowed) "unknown effect permission";
    let load = image_load package in
    require (Z.leq load limit) "source package work refused";
    let package_work = match V.Program_package.scalar_cost package with
      | Some work -> Z.add load (Z.sub work (V.Scalar_work.load (String.length package)))
      | _ -> failwith "source package work refused" in
    require (Z.leq package_work limit) "source package work refused";
    let pkg = match V.Program_package.admit_base64 ~compiler
      ~metered:true ~point_ops:true ~loops:true ~consts:true package with
      | Ok pkg -> pkg | Error err -> failwith (V.Program_package.error_message err) in
    let abi = Yojson.Safe.from_string pkg.result.abi_json in
    let fn = match J.(abi |> member "functions" |> to_list) |> List.filter (fun item ->
      J.(item |> member "name" |> to_string) = name) with
      | [fn] -> fn | _ -> failwith "public method absent or ambiguous" in
    let inputs = J.(fn |> member "inputs" |> to_list |> List.map to_string) in
    let output = J.(fn |> member "output" |> to_string) in
    require (Option.fold ~none:true ~some:(( = ) (inputs, output)) expected) "method signature differs or is unsupported";
    let inputs = List.map kind inputs and output = kind output in
    let profile = V.Code_check.profile pkg.program in
    let facts = match profile with
      | V.Code_check.Program facts when facts.xcalls = [] -> facts
      | _ -> failwith "target needs external call verification" in
    let code = C.fix_jumps (V.Code_check.code pkg.program) in
    let effects = method_effects facts code name inputs in
    let denied = List.filter (fun effect -> not (List.mem effect allowed)) effects in
    require (denied = []) ("method effects exceed permission: " ^ String.concat "," denied);
    let cost = match V.Code_check.scalar_cost pkg.envelope with
      | Some cost -> cost | None -> failwith "program effort missing" in
    Ok {origin = Package; target; name; inputs; output; effects; encoded = Base64.encode_exn pkg.envelope;
      hash = Digestif.SHA256.(to_hex (digest_string pkg.envelope)); code; profile; package_work; cost}
  with Failure reason -> Error reason

let matches t image = String.equal t.encoded image

let stored_method ~archived ~target ~name ~inputs ~output ~limit encoded =
  let ( let* ) = Result.bind in
  let* raw = Base64.decode encoded |> Result.map_error (fun _ -> "stored Program encoding differs") in
  let* cost = Option.to_result ~none:"program effort missing" (V.Code_check.scalar_cost raw) in
  if Z.gt cost limit then Error "stored Program exceeds requested work" else
    let* loaded = C.decode_stored ~archived:(fun ~mode:_ _ -> archived) ~slots:false ~view:false ~trusted:[]
      ~point_ops:true "binary" encoded raw |> Option.to_result ~none:"stored Program refused" in
    if List.length (List.filter (fun (m, _) -> m = name) (C.extract_methods loaded.code)) <> 1 then
      Error "public method absent or ambiguous" else
      try Ok {origin = Binary; target; name; inputs = List.map kind inputs; output = kind output;
        effects = V.Program_policy.capability_effects Flow.Stored_call; encoded;
        hash = Digestif.SHA256.(to_hex (digest_string raw)); code = loaded.code; profile = loaded.profile;
        package_work = cost; cost}
      with Failure why -> Error why

let prepare ~compiler ~target ~name ~inputs ~output ~allowed ~limit ~package =
  method_at ~compiler ~target ~name ~allowed ~limit ~package (Some (inputs, output))

let installed_method ~target ~name ~inputs ~output ~limit encoded =
  let ( let* ) = Result.bind in
  let* raw = Base64.decode encoded |> Result.map_error (fun _ -> "installed Program encoding differs") in
  let* cost = Option.to_result ~none:"program effort missing" (V.Code_check.scalar_cost raw) in
  if Z.gt cost limit then Error "installed Program exceeds requested work" else
  let* image = V.Code_check.decode_program_source ~slots:true ~point_ops:true raw
    |> Result.map_error V.Code_check.error_message in
  match V.Code_check.profile image with
  | Program facts as profile ->
    let* pins = V.Program_targets.read raw facts.xcalls in
    if facts.xcalls <> [] && Option.is_none pins then Error "installed call pins missing" else
    let code = C.fix_jumps (V.Code_check.code image) in
    if List.length (List.filter (fun (method_name, _) -> method_name = name) (C.extract_methods code)) <> 1 then
      Error "public method absent or ambiguous" else
    (try
      let inputs = List.map kind inputs and output = kind output in
      let effects = method_effects facts code name inputs in
      Ok {origin = Installed; target; name; inputs; output; effects; encoded;
        hash = Digestif.SHA256.(to_hex (digest_string raw)); code; profile; package_work = cost; cost}
    with Failure why -> Error why)
  | _ -> Error "checked Program profile missing"

let installed ~sites ~compiler ~target ~name ~limit ~package ~image =
  let allowed = if sites then journal_effects else storage_effects in
  Result.bind (method_at ~compiler ~target ~name ~allowed ~limit ~package None) (fun checked ->
    if matches checked image then Ok checked else Error "installed image differs from source package")

let report t ~root =
  let strings xs = `List (List.map (fun s -> `String s) xs) in
  `Assoc ["ledger_root", `String root; "address", `String t.target;
    "image_sha256", `String t.hash; "method", `String t.name;
    "inputs", strings (List.map Flow.kind_name t.inputs); "declared_output", `String (Flow.kind_name t.output);
    "effects", strings t.effects]

module Sites = Map.Make(Int)

type caller = { sites : t Sites.t; image : string }

let package_work t = t.package_work

let build_caller ~persist targets ~limit source =
  let ( let* ) = Result.bind in
  let* () = if targets = [] || List.length targets > V.Program_limits.max_external_calls then
    Error "external ABI count outside Program limit" else Ok () in
  let* () = if persist || List.for_all (fun t ->
    List.for_all (fun item -> List.mem item storage_effects) t.effects) targets then Ok ()
    else Error "external effect needs an economic journal" in
  let target_work = List.fold_left (fun total t -> Z.add total t.package_work) Z.zero targets in
  let* files = V.Program_package.normalize ~main:"main.aml" [V.Program_package.{path = "main.aml"; body = source}]
    |> Result.map_error V.Program_package.error_message in
  let* remaining = match V.Program_package.source_cost files with
    | Some work when Z.leq (Z.add target_work work) limit -> Ok (Z.sub (Z.sub limit target_work) work)
    | _ -> Error "linked sources exceed requested work" in
  let binding t =
    let keys = ["schema", `String "aml_call_1"; "address", `String t.target;
      "image_sha256", `String t.hash; "method", `String t.name] in
    `Assoc (if t.origin = Package then keys else keys @
      ["inputs", `List (List.map (fun k -> `String (Flow.kind_name k)) t.inputs); "output", `String (Flow.kind_name t.output)]) in
  let link = Yojson.Safe.to_string (match targets with [t] -> binding t | rest -> `List (List.map binding rest)) in
  let source_material = V.Oct_compile.ordered_sources ["main.aml", source; "link.json", link] in
  let build () =
    let ast = V.Oct_parse.parse source in
    if ast.V.Oct_lang.declaration <> V.Oct_lang.ProgramDecl then Error "Program declaration required" else
    let base = V.Oct_compile.compile_ast ~metered:true ~loops:true ~checked:true
      ~abi:V.Oct_compile.Source_abi ~source_mode:"multi" ~source_material ast in
    match base.error, base.program_facts with
    | Some reason, _ -> Error reason
    | None, None -> Error "caller facts missing"
    | None, Some facts ->
      let* code = V.Bytecode.decode base.bytecode in
      let spec t = V.Oct_compile.{method_name = t.name; inputs = t.inputs; output = t.output;
        capabilities = if t.origin = Binary || t.origin = Installed &&
          List.for_all (fun effect -> List.mem effect t.effects) journal_effects then [Flow.Stored_call]
          else List.filter_map (Flow.capability_of_name ~slots:persist) t.effects} in
      let* facts = V.Oct_compile.attach_xcalls code facts (List.map spec targets) in
      let* facts = V.Program_policy.complete code facts in
      let covered (call : Flow.xcall) t =
        let owner = List.fold_left (fun prior (entry : Flow.entry) ->
          if entry.target <= call.pc && Option.fold ~none:true ~some:(fun (prev : Flow.entry) -> prev.target < entry.target) prior
          then Some entry else prior) None facts.entries in
        Option.fold ~none:false ~some:(fun (entry : Flow.entry) ->
          List.for_all (fun effect -> List.mem effect entry.effects) t.effects) owner in
      let* () = if List.for_all2 covered facts.xcalls targets then Ok ()
        else Error "caller method does not cover target effects" in
      let base = if not persist then base else
        let pins = List.map (fun t -> `List [`String t.target; `String t.hash]) targets in
        let fields = J.to_assoc (Yojson.Safe.from_string base.certificate_json) in
        {base with certificate_json = Yojson.Safe.to_string (`Assoc (("call_targets", `List pins) :: fields))} in
      let result = V.Oct_compile.emit_program_with_facts ~slots:persist base facts in
      match result.error, result.program_envelope with
      | None, Some image -> Ok (image, remaining, result, link)
      | Some reason, _ -> Error reason
      | _ -> Error "caller image missing" in
  try build () with
  | V.Oct_lex.LexError (reason, _, _) | V.Oct_parse.ParseError (reason, _, _)
  | V.Oct_emit.GenError (reason, _) | V.Oct_gen.GenError (reason, _, _) -> Error reason
  | exn -> let result = V.Oct_compile.compile_exception exn in
    Error (Option.value ~default:"caller could not compile" result.error)

let compile_caller ?(persist = false) targets ~limit source =
  Result.map (fun (image, _, _, _) -> image) (build_caller ~persist targets ~limit source)

let read_caller ~persist targets ~limit ~source ~image =
  let ( let* ) = Result.bind in
  let remaining = Z.sub limit (V.Scalar_work.load (String.length image)) in
  let* () = if Z.sign remaining > 0 then Ok () else Error "caller image exceeds requested work" in
  let* expected, remaining, result, link = build_caller ~persist targets ~limit:remaining source in
  let* () = if String.equal expected image then Ok () else Error "caller differs from linked sources" in
  let* program = V.Code_check.decode_program_source ~slots:persist ~point_ops:true expected
    |> Result.map_error V.Code_check.error_message in
  match V.Code_check.profile program with
  | Program facts when List.length facts.xcalls = List.length targets ->
    let sites = List.fold_left2 (fun sites (call : Flow.xcall) link ->
      Sites.add call.pc link sites) Sites.empty facts.xcalls targets in
    let sources = V.Program_package.[{path = "main.aml"; body = source}; {path = "link.json"; body = link}] in
    let package = V.Program_package.{main = "main.aml"; sources; result; envelope = expected; program} in
    Ok ({sites; image = expected}, package, remaining)
  | _ -> Error "linked instruction map differs"

let admit_caller targets ~limit ~source ~image =
  Result.map (fun (caller, package, left) -> caller, package.V.Program_package.program, left)
    (read_caller ~persist:false targets ~limit ~source ~image)

let value_ok value =
  Vm.scalar_valid value && match value with
  | Vm.VAddr addr -> Octra_core.Crypto.is_octra_address addr
  | VU64 z -> Z.sign z >= 0 && Z.numbits z <= 64
  | VU128 z -> Z.sign z >= 0 && Z.numbits z <= 128
  | VU256 z -> Z.sign z >= 0 && Z.numbits z <= 256
  | VBytes32 s -> String.length s = 32
  | _ -> true

let result t ~spent ~limit (r : C.exec_result) =
  match r.success, r.return_value with
  | true, Some v when value_ok v && Result.is_ok (V.Program_input.validate [t.output] [v]) ->
    (match V.Cost.charge ~used:spent ~cost:r.effort_used ~limit with
     | Some effort_used -> Ok Vm.{return_value = v; effort_used; events = r.events}
     | None -> Error "external call effort exceeded")
  | _ -> Error (if r.success then "external result differs" else "external method refused")

let context compiled ~caller ~store ~journal ctx =
  let parent = Base64.encode_exn compiled.image in
  let prepare from target name values (scope : Vm.call_scope) =
    let ( let* ) = Result.bind in
    let* t = Option.bind scope.site (fun pc -> Sites.find_opt pc compiled.sites)
      |> Option.to_result ~none:"external call site differs" in
    let* () = if ctx.Vm.scalar_work && ctx.proof_exec = Octra_core.Rule_graph.Active
      && from = caller && target = t.target && name = t.name && scope.depth > 0 && scope.depth <= 8
      then Ok () else Error "external call identity differs" in
    let* () = if List.for_all (fun item -> List.mem item storage_effects) t.effects
      then Ok () else Error "external effect needs an economic journal" in
    let limit = Option.value ~default:0 scope.limit in
    let* parent_image = match C.encoded_with_overlay journal store caller with
      | Some ("source", image) -> Ok image | _ -> Error "caller source image absent" in
    let* spent = match V.Cost.charge_z ~used:0 ~cost:(image_load parent_image) ~limit with
      | Some n -> Ok n | None -> Error "external call effort exceeded" in
    let* () = if parent = parent_image then Ok () else Error "caller image changed" in
    let* encoded = match C.encoded_with_overlay journal store target with
      | Some ("source", image) -> Ok image | _ -> Error "external source image absent" in
    let* spent = match V.Cost.charge_z ~used:spent ~cost:(image_load encoded) ~limit with
      | Some n -> Ok n | None -> Error "external call effort exceeded" in
    let* () = if matches t encoded then Ok () else Error "external image changed" in
    let* () = if List.for_all value_ok values && Result.is_ok (V.Program_input.validate t.inputs values)
      then Ok () else Error "external argument differs" in
    let params = List.map (V.Receipt_view.nested_call_arg_json ~typed:true) values in
    let* spent = match C.call_work ~active:true ~limit ~spent None params with
      | Some n -> Ok n | None -> Error "external call effort exceeded" in
    let* spent = match V.Cost.charge_z ~used:spent ~limit ~cost:(Z.add t.cost (P.snapshot_effort journal)) with
      | Some n -> Ok n | None -> Error "external call effort exceeded" in
    let saved = P.snapshot journal in
    let state async_exec =
      let storage_tbl = P.checkout_storage journal target ~fallback:(fun () -> C.load_storage store target) in
      let ctx = {ctx with Vm.async_exec; fhe_memory = scope.memory; byte_work = scope.bytes; node_id = target;
        do_transfer = (fun _ _ _ -> false);
        call_contract = (fun _ _ _ _ _ -> Error "unlinked call");
        call_async = (fun _ _ _ _ _ -> Lwt.return_error "unlinked call");
        deploy_contract = (fun _ _ _ _ _ -> Error "unlinked deployment");
        deploy_async = (fun _ _ _ _ _ -> Lwt.return_error "unlinked deployment")} in
      C.setup_call_state_values ~ctx ~depth:scope.depth ~limit:(limit - spent) ~caller:from ~address:target
        ~strict_values:true ~storage_kinds:(C.storage_kinds t.profile) ~value:Z.zero ~storage_tbl
        ~method_name:name ~params:values () in
    let finish r = match result t ~spent ~limit r with
      | Ok _ as answer -> answer
      | Error _ as answer -> P.restore journal saved; answer in
    Ok (t.code, state, finish, fun () -> P.restore journal saved) in
  {ctx with Vm.call_contract = (fun from target name values scope ->
     Result.bind (prepare from target name values scope) (fun (code, state, finish, restore) ->
       try finish (C.run_fixed_from_dispatcher (state false) code) with exn -> restore (); raise exn));
    call_async = (fun from target name values scope -> match prepare from target name values scope with
      | Error reason -> Lwt.return_error reason
      | Ok (code, state, finish, restore) -> Octra_core.Exec_resource.catch (fun () ->
        Octra_core.Exec_resource.bind (C.run_fixed_async (state true) code) (fun result -> Lwt.return (finish result)))
        (fun exn -> restore (); Lwt.fail exn))}